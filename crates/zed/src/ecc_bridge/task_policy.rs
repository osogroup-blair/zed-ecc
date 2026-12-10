//! Task-scoped bridge policy. The trusted ECC launcher owns the immutable descriptor,
//! mounts, native tool profile, relay and authorization journal. This policy is not
//! a substitute for those controls.
use serde_json::{Value,json};
use std::{fs,io,path::{Path,PathBuf},os::unix::fs::{MetadataExt,PermissionsExt}};
const MAX_FILE: usize=2*1024*1024;
const TOOLS: &[&str]=&["list_directory","read_file","write_file","edit_file"];
#[derive(Clone)]
pub(super) struct Execution {
    pub stage: String,
    pub scope_hash: String,
    pub request_id: String,
    prompt: String,
    reads: Vec<String>,
    writes: Vec<String>,
    protected: Vec<String>,
    tools: Vec<String>,
}
fn within(root:&str,p:&str)->bool { p==root || p.strip_prefix(root).is_some_and(|s|s.starts_with('/')) }
fn relative(p:&str)->bool {
    !p.is_empty() && p.len()<=240 && p.split('/').all(|part|{
        let lower=part.to_ascii_lowercase();
        let words:Vec<_>=lower.split(['.','_','-']).collect();
        part.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && part.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'|b'.'))
            && !["runtime","evidence","logs","node_modules","secrets","credentials","project"].contains(&lower.as_str())
            && !words.iter().any(|w|["secret","credential","token","password","privatekey","apikey"].contains(w))
            && !words.windows(2).any(|w|(w[0]=="private"||w[0]=="api")&&w[1]=="key")
            && ![".pem",".key",".p12",".pfx",".sqlite",".sqlite3",".db"].iter().any(|s|lower.ends_with(*s))
    })
}
fn digest(s:&str)->bool {s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn identity(s:&str)->bool {!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-'))}
fn strings(v:&Value,max:usize,check:impl Fn(&str)->bool)->Option<Vec<String>>{
    let a=v.as_array()?;if a.len()>max{return None}
    let mut out=Vec::new();
    for x in a {let s=x.as_str()?;if !check(s)||out.iter().any(|v|v==s){return None}out.push(s.to_owned());}
    Some(out)
}
impl Execution {
    pub fn load(task_hash:&str,instance:&str)->io::Result<Option<Self>>{
        let Some(raw)=std::env::var_os("ECC_BRIDGE_TASK_EXECUTION") else{return Ok(None)};
        let invalid=||io::Error::new(io::ErrorKind::InvalidInput,"Invalid ECC task execution descriptor");
        let p=PathBuf::from(raw);let st=fs::symlink_metadata(&p)?;
        if !p.is_absolute()||fs::canonicalize(&p)?!=p||!st.is_file()||st.nlink()!=1||st.permissions().mode()&0o077!=0||st.len()>32768 {return Err(invalid())}
        let bytes=fs::read(&p)?;if bytes.len()>32768{return Err(invalid())}
        let v:Value=serde_json::from_slice(&bytes).map_err(|_|invalid())?;
        Self::parse(&v,task_hash,instance).map(Some).ok_or_else(invalid)
    }
    fn parse(v:&Value,task_hash:&str,instance:&str)->Option<Self>{
        let o=v.as_object()?;if o.len()!=10||v["taskHash"].as_str()!=Some(task_hash)||v["instanceId"].as_str()!=Some(instance){return None}
        let stage=v["stage"].as_str()?;let scope=v["scopeHash"].as_str()?;let req=v["requestId"].as_str()?;let prompt=v["prompt"].as_str()?;
        if !matches!(stage,"policy_preflight"|"runtime_preflight"|"execution")||!digest(scope)||!identity(req)||prompt.trim().is_empty()||prompt.len()>4096||prompt.contains('\0'){return None}
        let reads=strings(&v["readPaths"],100,relative)?;let writes=strings(&v["writePaths"],100,relative)?;
        let protected=strings(&v["protectedPaths"],100,relative)?;let tools=strings(&v["tools"],4,|s|TOOLS.contains(&s))?;
        if reads.is_empty()||tools.is_empty()||!tools.iter().any(|s|s=="read_file")||
            writes.iter().any(|w|!reads.iter().any(|r|within(r,w))||protected.iter().any(|p|within(p,w)||within(w,p)))||
            tools.iter().any(|t|matches!(t.as_str(),"write_file"|"edit_file")&&writes.is_empty()){return None}
        Some(Self{stage:stage.to_owned(),scope_hash:scope.to_owned(),request_id:req.to_owned(),prompt:prompt.to_owned(),reads,writes,protected,tools})
    }
    pub fn enabled(&self)->bool {self.stage=="execution"}
    pub fn runtime_profile_required(&self)->bool {self.stage=="runtime_preflight"||self.enabled()}
    pub fn tools(&self)->&[String] {&self.tools}
    pub fn prompt_matches(&self,request:&str,prompt:&str)->bool {self.enabled()&&request==self.request_id&&prompt==self.prompt}
    pub fn describe(&self)->Value {json!({"stage":self.stage,"scopeHash":self.scope_hash,"requestId":self.request_id,"tools":self.tools,"promptEnabled":self.enabled()})}
    // Native paths are rooted at the worktree basename, not arbitrary absolute paths.
    // A write mount root must be an existing directory, never the write target itself.
    pub fn target(&self,root:&Path,tool:&str,input:&Value)->Option<PathBuf>{
        if !self.tools.iter().any(|t|t==tool)||fs::canonicalize(root).ok().as_deref()!=Some(root){return None}
        let o=input.as_object()?;let path=input["path"].as_str()?;let base=root.file_name()?.to_str()?;
        let (write,list)=match tool{
            "list_directory" if o.len()==1=>(false,true),
            "read_file" if o.keys().all(|k|matches!(k.as_str(),"path"|"start_line"|"end_line"))&&["start_line","end_line"].iter().all(|k|input.get(*k).is_none_or(|x|x.is_null()||x.as_u64().is_some_and(|n|n>0&&n<=u32::MAX as u64)))=>(false,false),
            "write_file" if o.keys().all(|k|matches!(k.as_str(),"path"|"content"))&&input.get("content").is_none_or(|v|v.as_str().is_some_and(|s|s.len()<=MAX_FILE))=>(true,false),
            "edit_file" if o.keys().all(|k|matches!(k.as_str(),"path"|"edits"))&&input.get("edits").is_none_or(|v|v.as_array().is_some_and(|a|a.len()<=256)&&v.to_string().len()<=MAX_FILE)=>(true,false),
            _=>return None,
        };
        let rel=if list&&(path==base||path==format!("{base}/")){""}else{let p=path.strip_prefix(base)?.strip_prefix('/')?;if !relative(p){return None}p};
        if write{
            if !self.writes.iter().any(|w|rel!=w&&within(w,rel))||self.protected.iter().any(|p|within(p,rel)||within(rel,p)){return None}
        }else if !(list&&rel.is_empty())&&!self.reads.iter().any(|r|within(r,rel)||list&&within(rel,r)){return None}
        let target=root.join(rel);
        match fs::symlink_metadata(&target){
            Ok(st)=>{
                if fs::canonicalize(&target).ok().as_ref()!=Some(&target){return None}
                if list {if !st.is_dir(){return None}}else if !st.is_file()||st.nlink()!=1||st.len()>MAX_FILE as u64{return None}
            }
            Err(e) if write&&tool=="write_file"&&e.kind()==io::ErrorKind::NotFound=>{
                let parent=target.parent()?;if fs::canonicalize(parent).ok().as_deref()!=Some(parent)||!parent.is_dir(){return None}
            }
            _=>return None,
        }
        Some(target)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn value()->Value{json!({"stage":"policy_preflight","taskHash":"a".repeat(64),"instanceId":"instance","scopeHash":"b".repeat(64),"requestId":"request","prompt":"approved task","readPaths":["src","docs"],"writePaths":["src"],"protectedPaths":["docs"],"tools":["read_file","list_directory","write_file","edit_file"]})}
    #[test]fn runtime_preflight_requires_profile_but_never_enables_prompt(){
        let mut v=value();
        let e=Execution::parse(&v,&"a".repeat(64),"instance").unwrap();
        assert!(!e.runtime_profile_required());
        v["stage"]=json!("runtime_preflight");
        let e=Execution::parse(&v,&"a".repeat(64),"instance").unwrap();
        assert!(e.runtime_profile_required());
        assert!(!e.enabled());
        assert!(!e.prompt_matches("request","approved task"));
        assert_eq!(e.tools().len(),4);
        v["stage"]=json!("execution");
        assert!(Execution::parse(&v,&"a".repeat(64),"instance").unwrap().runtime_profile_required());
    }
    #[test]fn strict_descriptor_and_scope(){
        let mut v=value();let e=Execution::parse(&v,&"a".repeat(64),"instance").unwrap();assert!(!e.enabled());assert!(!e.prompt_matches("request","approved task"));
        v["stage"]=json!("execution");let e=Execution::parse(&v,&"a".repeat(64),"instance").unwrap();assert!(e.prompt_matches("request","approved task"));assert!(!e.prompt_matches("wrong","approved task"));
        v["writePaths"]=json!(["docs"]);assert!(Execution::parse(&v,&"a".repeat(64),"instance").is_none());
        v=value();v["tools"]=json!(["read_file","terminal"]);assert!(Execution::parse(&v,&"a".repeat(64),"instance").is_none());
        for s in ["../x","src/.zed","src/api_key.txt","src//x","/src","src/secret.json"]{assert!(!relative(s))}
    }
}
