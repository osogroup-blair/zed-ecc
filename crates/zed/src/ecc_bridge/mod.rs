//! ECC native prompt qualification; single disposable turn with observable completion.
use serde_json::{Value, json};
use futures::{StreamExt, channel::mpsc};
use gpui::{App, Entity, Subscription};
use acp_thread::{AcpThread, AcpThreadEvent, AgentConnection, AuthorizationKind, SelectedPermissionOutcome, ToolCallStatus};
use agent_client_protocol::v2::schema as acp;
use agent::{NativeAgent, NativeAgentConnection, ThreadStore, Templates};
use std::{rc::Rc, cell::RefCell};
use util::path_list::PathList;
use workspace::WorkspaceStore;
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::{UnixListener, UnixStream}},
    path::Path,
    time::Duration,
    sync::mpsc as sync_mpsc,
};

const PROTOCOL: &str = "0.7.0";
const FOLLOWUP: &str = "From our previous conversation, reply with only the exact sentence I asked you to put in the file, without quotes or markdown. Do not call any tools or modify any files.";
const METHODS: &[&str] = &["bridge.health", "bridge.version", "capabilities.list", "workspace.inspect", "session.create", "session.inspect", "model.list", "model.select", "model.current", "session.prompt", "session.status", "session.cancel", "permission.respond", "events.read", "events.subscribe"];
// Until general authorization and sandboxing are qualified, accept only this exact prompt.
const SMOKE_PROMPT: &str = "Use the native list_directory and write_file tools to create exactly ecc-runtime-smoke/application/hello.txt containing Created by the native Zed agent. followed by a newline. Do not modify any other file or use a terminal. When finished, report completion.";
const MAX_REQUEST: u64 = 16 * 1024;

// Bootstrap remains read-only. An explicit immutable task descriptor selects
// policy preflight or the separately governed execution capability.
mod task_policy;
const TASK_MODE: &str = "authorized_task_v1";
const TASK_METHODS: &[&str] = &["bridge.health","bridge.version","capabilities.list","workspace.inspect","session.create","session.inspect","session.status","events.read"];
#[derive(Clone)]
struct TaskBinding { task_hash: String, instance_id: String, execution: Option<task_policy::Execution> }
fn task_binding() -> io::Result<Option<TaskBinding>> {
    let raw = std::env::var_os("ECC_BRIDGE_TASK_BINDING");
    let Some(raw) = raw else {
        if std::env::var_os("ECC_BRIDGE_TASK_EXECUTION").is_some(){return Err(io::Error::new(io::ErrorKind::InvalidInput,"Task execution requires task binding"))}
        return Ok(None);
    };
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput,"Invalid ECC task binding or conflicting mode");
    if std::env::var_os("ECC_BRIDGE_PLAN").is_some() || std::env::var_os("ECC_BRIDGE_ARCHIVE_SESSION").is_some() || std::env::var_os("ECC_BRIDGE_CONTINUATION").is_some() { return Err(invalid()); }
    let raw = raw.to_str().ok_or_else(invalid)?;
    if raw.len() > 1024 { return Err(invalid()); }
    let v: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    let mut b=parse_task_binding(&v).ok_or_else(invalid)?;
    b.execution=task_policy::Execution::load(&b.task_hash,&b.instance_id)?;
    Ok(Some(b))
}
fn parse_task_binding(v: &Value) -> Option<TaskBinding> {
    let obj = v.as_object()?;
    if obj.len()!=3 || obj.get("mode")?.as_str()?!=TASK_MODE { return None; }
    let h=obj.get("taskHash")?.as_str()?;
    let i=obj.get("instanceId")?.as_str()?;
    if h.len()!=64 || !h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || i.is_empty() || i.len()>128 || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-' || b==b'_') { return None; }
    Some(TaskBinding{task_hash:h.to_owned(),instance_id:i.to_owned(),execution:None})
}
fn task_params_match(v: &Value, b: &TaskBinding, token: &str) -> bool {
    v["token"].as_str()==Some(token) && v["taskHash"].as_str()==Some(b.task_hash.as_str())
        && v["instanceId"].as_str()==Some(b.instance_id.as_str())
}
fn decorate_task(result: &mut Value, b: &TaskBinding) {
    result["taskMode"]=json!(TASK_MODE);
    result["taskHash"]=json!(b.task_hash);
    result["instanceId"]=json!(b.instance_id);
    if result.get("promptEnabled").is_some() { result["promptEnabled"]=json!(b.execution.as_ref().is_some_and(|e|e.enabled())); }
    if let Some(e)=&b.execution { result["executionPolicy"]=e.describe(); }
}
#[cfg(test)]
mod task_binding_tests {
    use super::*;
    #[test]
    fn exact_binding_and_identity() {
        let v=json!({"mode":TASK_MODE,"taskHash":"a".repeat(64),"instanceId":"run-1"});
        let b=parse_task_binding(&v).unwrap();
        assert!(task_params_match(&json!({"token":"token","taskHash":"a".repeat(64),"instanceId":"run-1"}), &b,"token"));
        assert!(!task_params_match(&json!({"token":"token","taskHash":"b".repeat(64),"instanceId":"run-1"}), &b,"token"));
        assert!(!task_params_match(&json!({"token":"bad","taskHash":"a".repeat(64),"instanceId":"run-1"}), &b,"token"));
        assert!(!TASK_METHODS.contains(&"session.prompt"));
        assert!(!TASK_METHODS.contains(&"permission.respond"));
        assert!(!TASK_METHODS.contains(&"events.subscribe"));
    }
    #[test]
    fn rejects_malformed_and_extra_fields() {
        for v in [json!({"mode":TASK_MODE,"taskHash":"a","instanceId":"run-1"}),json!({"mode":TASK_MODE,"taskHash":"a".repeat(64),"instanceId":"../x"}),json!({"mode":TASK_MODE,"taskHash":"a".repeat(64),"instanceId":"run-1","extra":true}),json!({"mode":"fixed_smoke_task","taskHash":"a".repeat(64),"instanceId":"run-1"})] {
            assert!(parse_task_binding(&v).is_none());
        }
    }
}

type Reply = sync_mpsc::SyncSender<Value>;
enum NativeRequest {
    Workspace(Reply),
    Archive(String, Reply),
    UiAudit(String, String, bool, Reply),
    Restore(String, String, Reply),
    Create(String, Reply),
    Inspect(String, Reply),
    RuntimeInspect(String, Reply),
    Models(String, Reply),
    Select(String, String, Reply),
    Current(String, Reply),
    Prompt(String, String, String, Reply),
    Status(String, Reply),
    Cancel(String, Reply),
    Respond(String, String, String, String, String, Option<Value>, Reply),
    Events(String, u64, Reply),
    Subscribe(String, u64, sync_mpsc::SyncSender<Value>, Reply),
}

struct ManagedSession {
    connection: Rc<NativeAgentConnection>,
    thread: Entity<AcpThread>,
    root: String,
    events: Rc<RefCell<EventJournal>>,
    _event_subscription: Subscription,
}

// Bounded, in-process event journal. No raw messages, tool arguments or secrets.
#[derive(Default)]
struct EventJournal {
    request_id: Option<String>,
    events: Vec<Value>,
    overflow: bool,
    subscriber: Option<sync_mpsc::SyncSender<Value>>,
}
impl EventJournal {
    fn record(&mut self, session_id: &str, kind: &str, payload: Value) {
        if self.events.len() >= 4096 { self.overflow = true; self.subscriber = None; return; }
        let millis = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis() as u64;
        let event = json!({"sequence":self.events.len()+1,"timestampMs":millis,
            "source":"zed.acp_thread_event","sessionId":session_id,
            "requestId":self.request_id,"type":kind,"payload":payload});
        self.events.push(event.clone());
        // Never block GPUI on a slow subscriber. Disconnect; cursor replay is authoritative.
        if self.subscriber.as_ref().is_some_and(|tx| tx.try_send(event).is_err()) {
            self.subscriber = None;
        }
    }
}
fn subscribe_events(thread: &Entity<AcpThread>, events: Rc<RefCell<EventJournal>>, cx: &mut App) -> Subscription {
    cx.subscribe(thread, move |entity, event: &AcpThreadEvent, cx| {
        let thread = entity.read(cx);
        let (kind, payload) = match event {
            AcpThreadEvent::StatusChanged => ("status.changed", json!({"observedStatus":format!("{:?}",thread.status())})),
            AcpThreadEvent::NewEntry => ("entry.added", json!({"observedEntryCount":thread.entries().len()})),
            AcpThreadEvent::EntryUpdated(index) => {
                let tool = match thread.entries().get(*index) {
                    Some(acp_thread::AgentThreadEntry::ToolCall(call)) => json!({"toolCallId":call.id.to_string(),"toolName":call.tool_name.as_ref().map(|name|name.to_string()),"observedToolStatus":format!("{:?}",call.status())}),
                    _ => Value::Null,
                };
                ("entry.updated",json!({"index":index,"observedTool":tool}))
            }
            AcpThreadEvent::ToolAuthorizationRequested(id) => ("permission.requested",json!({"permissionRequestId":id})),
            AcpThreadEvent::ToolAuthorizationReceived(id) => ("permission.received",json!({"permissionRequestId":id})),
            AcpThreadEvent::Stopped { activity_generation, stop_reason, .. } => ("activity.stopped",json!({"activityGeneration":activity_generation,"stopReason":stop_reason.as_ref().map(|reason|format!("{reason:?}"))})),
            AcpThreadEvent::Error => ("activity.error",json!({})),
            AcpThreadEvent::ConnectionLost => ("connection.lost",json!({})),
            _ => return,
        };
        events.borrow_mut().record(&thread.session_id().to_string(),kind,payload);
    })
}

fn matching_projects(store: &Entity<WorkspaceStore>, root: &str, cx: &App) -> Vec<Entity<project::Project>> {
    let mut matches = Vec::new();
    for weak in store.read(cx).workspaces() {
        if let Some(workspace) = weak.upgrade() {
            let project = workspace.read(cx).project().clone();
            let state = project.read(cx);
            let roots: Vec<String> = state.worktrees(cx).map(|tree| tree.read(cx).abs_path().to_string_lossy().into_owned()).collect();
            let visible: Vec<String> = state.visible_worktrees(cx).map(|tree| tree.read(cx).abs_path().to_string_lossy().into_owned()).collect();
            if state.is_local() && roots.len() == 1 && roots[0] == root && visible.len() == 1 && visible[0] == root {
                matches.push(project);
            }
        }
    }
    matches
}

fn authorized_session<'a>(session: &'a Option<ManagedSession>, store: &Entity<WorkspaceStore>, id: &str, cx: &App) -> Option<&'a ManagedSession> {
    let session = session.as_ref()?;
    if session.thread.read(cx).session_id().to_string() != id { return None; }
    let native = session.connection.thread(session.thread.read(cx).session_id(), cx)?;
    let project = native.read(cx).project();
    let matches = matching_projects(store, &session.root, cx);
    if matches.len() != 1 || matches[0].entity_id() != project.entity_id() { return None; }
    Some(session)
}

fn smoke_permission_allowed(root: &str, call: &acp_thread::ToolCall) -> bool {
    let root = Path::new(root);
    let app = root.join("application");
    let target = app.join("hello.txt");
    if root.file_name().and_then(|name| name.to_str()) != Some("ecc-runtime-smoke")
        || fs::canonicalize(root).ok().as_deref() != Some(root)
        || fs::canonicalize(&app).ok().as_ref() != Some(&app)
        || !app.is_dir()
        || call.sandbox_authorization_details.is_some()
        || call.sandbox_fallback_authorization_details.is_some()
        || call.subagent_session_info.is_some() { return false; }
    let Some(input) = call.raw_input.as_ref().and_then(Value::as_object) else { return false; };
    let Some(path) = input.get("path").and_then(Value::as_str) else { return false; };
    let name = call.tool_name.as_ref().map(|name| name.to_string());
    match name.as_deref() {
        Some("list_directory") => input.len() == 1 && matches!(path, "ecc-runtime-smoke" | "ecc-runtime-smoke/" | "ecc-runtime-smoke/application" | "ecc-runtime-smoke/application/"),
        Some("create_directory") => input.len() == 1 && matches!(path, "ecc-runtime-smoke/application" | "ecc-runtime-smoke/application/"),
        Some("write_file") => {
            // Zed streams writes: content may be absent or partial at authorization time.
            // Authorize the exact path only; independently verify final content on disk.
            path == "ecc-runtime-smoke/application/hello.txt"
                && input.keys().all(|key| key == "path" || key == "content")
                && input.get("content").is_none_or(|v| v.as_str().is_some_and(|s| "Created by the native Zed agent.\n".starts_with(s)))
                && matches!(fs::symlink_metadata(&target), Err(e) if e.kind() == io::ErrorKind::NotFound)
                && call.locations.iter().all(|location| location.path == target)
        }
        _ => false,
    }
}

// Planned mode is opt-in and only supports distinct, new text files in a disposable application directory.
fn approved_plan() -> io::Result<Vec<Value>> {
    let Some(raw) = std::env::var_os("ECC_BRIDGE_PLAN") else { return Ok(Vec::new()); };
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput,"Invalid scoped text-file plan");
    let plan: Vec<Value> = serde_json::from_str(raw.to_str().ok_or_else(invalid)?).map_err(|_|invalid())?;
    if !(2..=8).contains(&plan.len()) { return Err(invalid()); }
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    for task in &plan {
        let id = task["requestId"].as_str().ok_or_else(invalid)?;
        let prompt = task["prompt"].as_str().ok_or_else(invalid)?;
        let name = task["filename"].as_str().ok_or_else(invalid)?;
        let content = task["content"].as_str().ok_or_else(invalid)?;
        let stem = name.strip_suffix(".txt").ok_or_else(invalid)?;
        if id.is_empty() || id.len()>128 || !ids.insert(id) || !names.insert(name)
            || stem.is_empty() || stem.len()>64 || !stem.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'-' || b==b'_')
            || prompt.is_empty() || prompt.len()>4096 || content.is_empty() || content.len()>1024 {
            return Err(invalid());
        }
    }
    Ok(plan)
}
fn planned_file_matches(root: &Path, task: &Value) -> bool {
    let app = root.join("application");
    let target = app.join(task["filename"].as_str().unwrap_or_default());
    fs::canonicalize(root).ok().as_deref()==Some(root)
        && fs::canonicalize(&app).ok().as_ref()==Some(&app)
        && fs::canonicalize(&target).ok().as_ref()==Some(&target)
        && target.is_file() && fs::read(&target).ok().as_deref()==task["content"].as_str().map(str::as_bytes)
}
fn planned_permission_allowed(root: &str, task: &Value, call: &acp_thread::ToolCall) -> bool {
    let root = Path::new(root);
    let app = root.join("application");
    let name = task["filename"].as_str().unwrap_or_default();
    let target = app.join(name);
    let Some(base) = root.file_name().and_then(|s|s.to_str()) else { return false; };
    if base != "ecc-plan-smoke" || fs::canonicalize(root).ok().as_deref()!=Some(root)
        || fs::canonicalize(&app).ok().as_ref()!=Some(&app) || !app.is_dir()
        || call.sandbox_authorization_details.is_some() || call.sandbox_fallback_authorization_details.is_some()
        || call.subagent_session_info.is_some() { return false; }
    let Some(input) = call.raw_input.as_ref().and_then(Value::as_object) else { return false; };
    let Some(path) = input.get("path").and_then(Value::as_str) else { return false; };
    let tool = call.tool_name.as_ref().map(|n|n.to_string());
    match tool.as_deref() {
        Some("list_directory") => input.len()==1 && [base.to_owned(),format!("{base}/"),format!("{base}/application"),format!("{base}/application/")].iter().any(|p|p==path),
        Some("write_file") => path==format!("{base}/application/{name}")
            && input.keys().all(|k|k=="path" || k=="content")
            && input.get("content").is_none_or(|v|v.as_str().is_some_and(|s|task["content"].as_str().unwrap_or_default().starts_with(s)))
            && matches!(fs::symlink_metadata(&target),Err(e) if e.kind()==io::ErrorKind::NotFound)
            && call.locations.iter().all(|l|l.path==target),
        _ => false,
    }
}

fn model_info(info: &acp_thread::AgentModelInfo) -> Value {
    json!({"id":info.id.to_string(), "name":info.name.to_string(), "disabled":info.disabled.is_some()})
}

fn session_snapshot(session: &ManagedSession, cx: &App) -> Value {
    let id = session.thread.read(cx).session_id();
    let native = session.connection.thread(id, cx);
    let actual_roots: Vec<String> = native.as_ref().map(|thread| {
        thread.read(cx).project().read(cx).worktrees(cx).map(|tree| tree.read(cx).abs_path().to_string_lossy().into_owned()).collect()
    }).unwrap_or_default();
    let empty = native.as_ref().is_some_and(|thread| thread.read(cx).is_empty());
    json!({"source":"zed.native_agent", "sessionId":id.to_string(), "workspaceRoot":session.root,
        "nativeThreadPresent":native.is_some(), "actualProjectRoots":actual_roots, "emptyThread":empty, "promptEnabled":true, "persistenceQualified":false})
}

pub(crate) fn start(data_dir: &Path, workspace_store: Entity<WorkspaceStore>, cx: &mut App) -> io::Result<()> {
    let metadata = fs::metadata(data_dir)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "ECC data directory must be private (0700)"));
    }
    let path = data_dir.join(format!("ecc-bridge-{}.sock", std::process::id()));
    // Never unlink a preexisting socket. The launcher can choose a fresh runtime if needed.
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    // Only the GPUI foreground task reads native workspace entities. Socket I/O stays off it.
    let allowed_root = std::env::var("ECC_BRIDGE_ALLOWED_ROOT").map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ECC_BRIDGE_ALLOWED_ROOT required"))?;
    let token = std::env::var("ECC_BRIDGE_TOKEN").map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ECC_BRIDGE_TOKEN required"))?;
    if token.len() < 32 || !Path::new(&allowed_root).is_absolute() || fs::canonicalize(&allowed_root)? != Path::new(&allowed_root) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid ECC qualification root or token"));
    }
    let archive_id = std::env::var("ECC_BRIDGE_ARCHIVE_SESSION").ok();
    let continuation = archive_id.is_some() && std::env::var_os("ECC_BRIDGE_CONTINUATION").is_some();
    let binding = task_binding()?;
    let socket_binding = binding.clone();
    let plan = approved_plan()?;
    if !plan.is_empty() && (archive_id.is_some() || Path::new(&allowed_root).file_name().and_then(|n|n.to_str())!=Some("ecc-plan-smoke")) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,"Plan requires fresh disposable workspace and no archive mode"));
    }
    let (mut requests, mut receiver) = mpsc::channel::<NativeRequest>(4);
    cx.spawn(async move |cx| {
        let mut session: Option<ManagedSession> = None;
        // One explicit qualification turn per process. Repeated IDs never submit again.
        let mut turn: Option<(String, Rc<RefCell<Value>>)> = None;
        let mut submitted_count: usize = 0;
        let mut task_create_attempted = false;
        let mut task_prompt_attempted = false;
        let mut task_permissions = std::collections::HashSet::<String>::new();
        while let Some(request) = receiver.next().await {
            match request {
            NativeRequest::UiAudit(id, root, open, reply) => {
                if continuation || archive_id.as_deref() != Some(id.as_str()) || root != allowed_root {
                    let _ = reply.send(json!({"failure":"UI audit session or workspace not authorized"}));
                    continue;
                }
                let sid = acp::SessionId::new(std::sync::Arc::<str>::from(id.as_str()));
                let (store, reload) = cx.update(|cx| {
                    let store = ThreadStore::global(cx);
                    store.update(cx, |store, cx| store.reload(cx));
                    let reload = store.read(cx).reload_task();
                    (store, reload)
                });
                reload.await;
                let result = cx.update(|cx| {
                    let projects = matching_projects(&workspace_store, &root, cx);
                    if projects.len() != 1 { return json!({"failure":"Unique native workspace required"}); }
                    let Some(meta) = store.read(cx).thread_from_session_id(&sid) else { return json!({"failure":"Native thread not found"}); };
                    if meta.parent_session_id.is_some() || meta.folder_paths != PathList::new(&[Path::new(&root)]) {
                        return json!({"failure":"Native thread workspace mismatch"});
                    }
                    let project_id = projects[0].entity_id();
                    let Some(handle) = super::window_of_project(project_id, cx) else { return json!({"failure":"Native workspace window not found"}); };
                    match handle.update(cx, |multi, window, cx| {
                        let workspace = multi.workspace().clone();
                        if workspace.read(cx).project().entity_id() != project_id { return json!({"failure":"Authorized workspace not active"}); }
                        let Some(panel) = workspace.read(cx).panel::<agent_ui::AgentPanel>(cx) else { return json!({"failure":"Native agent panel not ready"}); };
                        let already_active = panel.read(cx).active_agent_thread(cx).is_some_and(|t| t.read(cx).session_id() == &sid && !t.read(cx).entries().is_empty());
                        if open {
                            workspace.update(cx, |ws, cx| { ws.focus_panel::<agent_ui::AgentPanel>(window, cx); });
                            window.activate_window();
                            if !already_active {
                                panel.update(cx, |panel, cx| panel.open_thread(sid.clone(), Some(PathList::new(&[Path::new(&root)])), None, window, cx));
                            }
                        }
                        let active = panel.read(cx).active_agent_thread(cx);
                        let active_id = active.as_ref().map(|t| t.read(cx).session_id().to_string());
                        let entries = active.as_ref().map(|t| t.read(cx).entries().len()).unwrap_or(0);
                        let status = active.as_ref().map(|t| format!("{:?}",t.read(cx).status()));
                        let visible = agent_ui::AgentPanel::is_visible(&workspace, cx);
                        json!({"source":"zed.agent_panel","sessionId":id,"workspaceRoot":root,"openRequested":open,"activeSessionId":active_id,"entryCount":entries,"nativeStatus":status,"panelVisible":visible})
                    }) {
                        Ok(result) => result,
                        Err(_) => json!({"failure":"Native window update failed"}),
                    }
                });
                let _ = reply.send(result);
            }
            NativeRequest::Archive(id, reply) => {
                if archive_id.as_deref() != Some(id.as_str()) && (plan.is_empty() || !cx.update(|cx| authorized_session(&session,&workspace_store,&id,cx).is_some())) {
                    let _ = reply.send(json!({"failure":"Archive session is not authorized"}));
                    continue;
                }
                let sid = acp::SessionId::new(std::sync::Arc::<str>::from(id.as_str()));
                let (store, reload) = cx.update(|cx| {
                    let store = ThreadStore::global(cx);
                    store.update(cx, |store, cx| store.reload(cx));
                    let reload = store.read(cx).reload_task();
                    (store, reload)
                });
                reload.await;
                let task = cx.update(|cx| {
                    if matching_projects(&workspace_store, &allowed_root, cx).len() != 1 { return None; }
                    let meta = store.read(cx).thread_from_session_id(&sid)?;
                    if meta.parent_session_id.is_some() || meta.folder_paths != PathList::new(&[Path::new(&allowed_root)]) { return None; }
                    Some(store.update(cx, |store, cx| store.load_thread(sid.clone(), cx)))
                });
                let Some(task) = task else {
                    let _ = reply.send(json!({"failure":"Persisted native thread or workspace not found"}));
                    continue;
                };
                let result = match task.await {
                    Ok(Some(saved)) => archive_snapshot(&id, &allowed_root, saved),
                    _ => json!({"failure":"Native thread content could not be loaded"}),
                };
                let _ = reply.send(result);
            }
            NativeRequest::Restore(id, root, reply) => {
                if !continuation || archive_id.as_deref() != Some(id.as_str()) || root != allowed_root {
                    let _ = reply.send(json!({"failure":"Restore session or workspace not authorized"})); continue;
                }
                if session.is_some() {
                    let result = cx.update(|cx| {
                        let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Restored session unavailable"}); };
                        let mut result = session_snapshot(existing, cx);
                        result["restored"] = json!(true);
                        result["entryCount"] = json!(existing.thread.read(cx).entries().len());
                        result
                    });
                    let _ = reply.send(result); continue;
                }
                let sid = acp::SessionId::new(std::sync::Arc::<str>::from(id.as_str()));
                let (store, reload) = cx.update(|cx| {
                    let store = ThreadStore::global(cx);
                    store.update(cx, |store, cx| store.reload(cx));
                    let reload = store.read(cx).reload_task();
                    (store, reload)
                });
                reload.await;
                let prepared = cx.update(|cx| {
                    let mut projects = matching_projects(&workspace_store, &root, cx);
                    if projects.len() != 1 { return None; }
                    let meta = store.read(cx).thread_from_session_id(&sid)?;
                    if meta.parent_session_id.is_some() || meta.folder_paths != PathList::new(&[Path::new(&root)]) { return None; }
                    let project = projects.pop()?;
                    let fs = workspace::AppState::global(cx).fs.clone();
                    let native = NativeAgent::new(store.clone(), Templates::new(), fs, cx);
                    let connection = Rc::new(NativeAgentConnection(native));
                    let task = connection.clone().load_session(sid.clone(), project, PathList::new(&[Path::new(&root)]), None, cx);
                    Some((connection, task))
                });
                let Some((connection, task)) = prepared else { let _ = reply.send(json!({"failure":"Persisted native session or authorized workspace unavailable"})); continue; };
                match task.await {
                    Ok(thread) => {
                        let events = Rc::new(RefCell::new(EventJournal::default()));
                        let subscription = cx.update(|cx| subscribe_events(&thread, events.clone(), cx));
                        let restored = ManagedSession { connection, thread, root, events, _event_subscription: subscription };
                        let result = cx.update(|cx| {
                            let mut result = session_snapshot(&restored, cx);
                            if result["sessionId"] != id || result["nativeThreadPresent"] != true || result["emptyThread"] != false || restored.thread.read(cx).entries().is_empty() { return json!({"failure":"Native restored identity or history mismatch"}); }
                            result["restored"] = json!(true);
                            result["entryCount"] = json!(restored.thread.read(cx).entries().len());
                            result
                        });
                        if result.get("failure").is_none() { session = Some(restored); }
                        let _ = reply.send(result);
                    }
                    Err(error) => { log::error!("ECC native restore failed: {error}"); let _ = reply.send(json!({"failure":"Native session restore failed"})); }
                }
            }
            NativeRequest::Workspace(reply) => {
            let _ = cx.update(|cx| {
                let mut workspaces = Vec::new();
                for weak in workspace_store.read(cx).workspaces() {
                    if let Some(workspace) = weak.upgrade() {
                        let project = workspace.read(cx).project().read(cx);
                        let roots: Vec<String> = project.visible_worktrees(cx)
                            .map(|tree| tree.read(cx).abs_path().to_string_lossy().into_owned())
                            .collect();
                        let all_roots: Vec<String> = project.worktrees(cx)
                            .map(|tree| tree.read(cx).abs_path().to_string_lossy().into_owned())
                            .collect();
                        workspaces.push(json!({"local":project.is_local(), "visibleRoots":roots, "allRoots":all_roots}));
                    }
                }
                let _ = reply.send(json!({"source":"zed.workspace_store", "workspaces":workspaces}));
            });
            }
            NativeRequest::Create(root, reply) => {
                if binding.is_some() && task_create_attempted {
                    let _ = reply.send(json!({"failure":"Task session creation already attempted; inspect or reconcile, never replay"}));
                    continue;
                }
                if root != allowed_root {
                    let _ = reply.send(json!({"failure":"Workspace is not authorized"}));
                    continue;
                }
                if let Some(existing) = session.as_ref() {
                    let result = cx.update(|cx| {
                        if matching_projects(&workspace_store, &root, cx).len() != 1 {
                            json!({"failure":"Authorized workspace is not uniquely open"})
                        } else { session_snapshot(existing, cx) }
                    });
                    let _ = reply.send(result);
                    continue;
                }
                let prepared = cx.update(|cx| {
                    let mut projects = matching_projects(&workspace_store, &root, cx);
                    if projects.len() != 1 { return None; }
                    let project = projects.pop()?;
                    let store = ThreadStore::global(cx);
                    let fs = workspace::AppState::global(cx).fs.clone();
                    let native = NativeAgent::new(store, Templates::new(), fs, cx);
                    let connection = Rc::new(NativeAgentConnection(native));
                    let task = connection.clone().new_session(project, PathList::new(&[Path::new(&root)]), cx);
                    Some((connection, task))
                });
                let Some((connection, task)) = prepared else {
                    let _ = reply.send(json!({"failure":"Authorized workspace is not uniquely open"}));
                    continue;
                };
                if binding.is_some() { task_create_attempted = true; }
                match task.await {
                    Ok(thread) => {
                        let events = Rc::new(RefCell::new(EventJournal::default()));
                        let subscription = cx.update(|cx| subscribe_events(&thread, events.clone(), cx));
                        let created = ManagedSession { connection, thread, root, events, _event_subscription: subscription };
                        let result = cx.update(|cx| session_snapshot(&created, cx));
                        session = Some(created);
                        let _ = reply.send(result);
                    }
                    Err(error) => {
                        log::error!("ECC native session creation failed: {error}");
                        let _ = reply.send(json!({"failure":"Native session creation failed"}));
                    }
                }
            }
            NativeRequest::Inspect(id, reply) => {
                let result = cx.update(|cx| {
                    match session.as_ref() {
                        Some(existing) if existing.thread.read(cx).session_id().to_string() == id => session_snapshot(existing, cx),
                        _ => json!({"failure":"Managed session not found"}),
                    }
                });
                let _ = reply.send(result);
            }
            NativeRequest::RuntimeInspect(id, reply) => {
                let result = cx.update(|cx| {
                    let Some(e) = binding.as_ref().and_then(|b| b.execution.as_ref()).filter(|e| e.runtime_profile_required()) else {
                        return json!({"failure":"Runtime profile capability unavailable"});
                    };
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else {
                        return json!({"failure":"Managed native session unavailable"});
                    };
                    let Some(thread) = existing.connection.thread(existing.thread.read(cx).session_id(), cx) else {
                        return json!({"failure":"Native thread unavailable"});
                    };
                    match thread.update(cx, |thread,cx| thread.ecc_bind_task_profile(e.tools(),cx)) {
                        Ok(tools) => json!({"source":"zed.native_agent","sessionId":id,"profile":"ecc-task","effectiveTools":tools,"profileBound":true,"writeConfirmationRequired":true,"modelId":"oso-router/oso/auto","stage":e.stage}),
                        Err(_) => json!({"failure":"Effective native profile rejected"}),
                    }
                });
                let _ = reply.send(result);
            }
            NativeRequest::Prompt(id, request_id, prompt, reply) => {
                let execution=binding.as_ref().and_then(|b|b.execution.as_ref());
                let task_mode=binding.is_some();
                if task_mode && (!execution.is_some_and(|e|e.prompt_matches(&request_id,&prompt))||task_prompt_attempted) {
                    let _ = reply.send(json!({"failure":"Task prompt not authorized or already attempted"}));
                    continue;
                }
                let planned = !plan.is_empty();
                let task_index = plan.iter().position(|task|task["requestId"].as_str()==Some(request_id.as_str()) && task["prompt"].as_str()==Some(prompt.as_str()));
                if (!task_mode && ((planned && task_index.is_none()) || (!planned && prompt != (if continuation { FOLLOWUP } else { SMOKE_PROMPT })))) || request_id.is_empty() || request_id.len() > 128 {
                    let _ = reply.send(json!({"failure":"Only the exact disposable qualification prompt is enabled"}));
                    continue;
                }
                if planned {
                    let index = task_index.unwrap();
                    let valid = cx.update(|cx| authorized_session(&session, &workspace_store, &id, cx).is_some());
                    if !valid { let _ = reply.send(json!({"failure":"Managed session unavailable"})); continue; }
                    if index < submitted_count {
                        let _ = reply.send(json!({"accepted":true,"requestId":request_id,"duplicate":true})); continue;
                    }
                    if index != submitted_count || turn.as_ref().is_some_and(|(_,outcome)|outcome.borrow()["state"]!="ended") {
                        let _ = reply.send(json!({"failure":"Plan task out of order or prior turn not completed"})); continue;
                    }
                } else if let Some((previous_id, _)) = &turn {
                    let valid = cx.update(|cx| authorized_session(&session, &workspace_store, &id, cx).is_some());
                    let result = if valid && previous_id == &request_id {
                        json!({"accepted":true,"requestId":request_id,"duplicate":true})
                    } else { json!({"failure":"A qualification turn already exists, or session is invalid"}) };
                    let _ = reply.send(result);
                    continue;
                }
                if task_mode { task_prompt_attempted=true; }
                let selected = cx.update(|cx| {
                    let existing = authorized_session(&session, &workspace_store, &id, cx)?;
                    let selector = existing.connection.model_selector(existing.thread.read(cx).session_id())?;
                    Some(selector.selected_model(cx))
                });
                let Some(selected) = selected else { let _ = reply.send(json!({"failure":"Managed session/model unavailable"})); continue; };
                match selected.await {
                    Ok(info) if info.id.to_string() == "oso-router/oso/auto" && info.disabled.is_none() => {},
                    _ => { let _ = reply.send(json!({"failure":"Expected native oso-router/oso/auto model"})); continue; }
                }
                let outcome = Rc::new(RefCell::new(json!({"state":"pending"})));
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else {
                        return json!({"failure":"Managed session or workspace unavailable"});
                    };
                    if task_mode || planned {
                        if format!("{:?}",existing.thread.read(cx).status())!="Idle" || existing.thread.read(cx).is_waiting_for_confirmation() || existing.thread.read(cx).had_error() {
                            return json!({"failure":"Expected idle healthy native thread"});
                        }
                        if submitted_count==0 && !existing.thread.read(cx).entries().is_empty() { return json!({"failure":"Expected empty native thread"}); }
                    } else if continuation {
                        if archive_id.as_deref() != Some(id.as_str()) || existing.thread.read(cx).entries().is_empty() || format!("{:?}",existing.thread.read(cx).status()) != "Idle" {
                            return json!({"failure":"Expected idle restored native thread"});
                        }
                    } else if !existing.thread.read(cx).entries().is_empty() {
                        return json!({"failure":"Expected empty native thread"});
                    }
                    let root = Path::new(&existing.root);
                    if task_mode {
                        let Some(native)=existing.connection.thread(existing.thread.read(cx).session_id(),cx) else {return json!({"failure":"Native thread unavailable"});};
                        if !native.read(cx).ecc_task_profile_bound() || execution.is_none_or(|e|native.read(cx).ecc_validate_task_profile(e.tools(),cx).is_err()) {return json!({"failure":"Native task runtime profile not verified"});}
                        if fs::canonicalize(root).ok().as_deref()!=Some(root) { return json!({"failure":"Task root changed"}); }
                    } else {
                    let app = root.join("application");
                    if fs::canonicalize(&app).ok().as_ref() != Some(&app)
                        || !app.is_dir() { return json!({"failure":"Expected real application directory"}); }
                    let target = app.join("hello.txt");
                    if planned {
                        if fs::canonicalize(root).ok().as_deref()!=Some(root) || !plan[..submitted_count].iter().all(|task|planned_file_matches(root,task)) { return json!({"failure":"Previously accepted file changed"}); }
                        let target = app.join(plan[submitted_count]["filename"].as_str().unwrap_or_default());
                        if !matches!(fs::symlink_metadata(&target),Err(e) if e.kind()==io::ErrorKind::NotFound) { return json!({"failure":"Planned target must be absent"}); }
                    } else if continuation {
                        if fs::canonicalize(&target).ok().as_ref() != Some(&target) || fs::read(&target).ok().as_deref() != Some(b"Created by the native Zed agent.\n".as_slice()) { return json!({"failure":"Prior verified file changed"}); }
                    } else if fs::symlink_metadata(&target).is_ok() { return json!({"failure":"Expected absent hello.txt"}); }
                    }
                    existing.events.borrow_mut().request_id = Some(request_id.clone());
                    let task = existing.connection.send_and_wait_for_completion(existing.thread.clone(), vec![prompt.into()], cx);
                    let outcome = outcome.clone();
                    cx.spawn(async move |_cx| {
                        let result = match task.await {
                            Ok(reason) => {
                                let reason = format!("{reason:?}");
                                if reason == "EndTurn" { json!({"state":"ended", "stopReason":"EndTurn"}) }
                                else if reason == "Cancelled" { json!({"state":"cancelled", "stopReason":"Cancelled"}) }
                                else { json!({"state":"failed", "stopReason":"OtherNativeStopReason"}) }
                            }
                            Err(error) => {
                                log::error!("ECC native qualification prompt failed: {error}");
                                json!({"state":"failed", "stopReason":"NativeExecutionError"})
                            }
                        };
                        *outcome.borrow_mut() = result;
                    }).detach();
                    json!({"accepted":true,"requestId":request_id,"duplicate":false})
                });
                if result.get("accepted").and_then(Value::as_bool) == Some(true) {
                    turn = Some((request_id, outcome));
                    if planned { submitted_count += 1; }
                }
                let _ = reply.send(result);
            }
            NativeRequest::Subscribe(id, after, sender, reply) => {
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Managed session or workspace unavailable"}); };
                    let mut journal = existing.events.borrow_mut();
                    if journal.overflow || after > journal.events.len() as u64 { return json!({"failure":"Event cursor invalid or journal overflowed"}); }
                    // Replay and live registration are atomic on the GPUI foreground task.
                    for event in &journal.events[after as usize..] {
                        if sender.try_send(event.clone()).is_err() { return json!({"failure":"Subscription queue unavailable"}); }
                    }
                    journal.subscriber = Some(sender);
                    json!({"source":"zed.acp_thread_event","sessionId":id,"after":after,"subscribed":true,"durable":false})
                });
                let _ = reply.send(result);
            }
            NativeRequest::Events(id, after, reply) => {
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Managed session or workspace unavailable"}); };
                    let journal = existing.events.borrow();
                    if after > journal.events.len() as u64 { return json!({"failure":"Event cursor is ahead of journal"}); }
                    let from = after as usize;
                    let to = (from+128).min(journal.events.len());
                    json!({"source":"zed.acp_thread_event","sessionId":id,"events":&journal.events[from..to],"nextCursor":to,"hasMore":to<journal.events.len(),"overflow":journal.overflow,"durable":false})
                });
                let _ = reply.send(result);
            }
            NativeRequest::Status(id, reply) => {
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Managed session or workspace unavailable"}); };
                    let thread = existing.thread.read(cx);
                    let outcome = turn.as_ref().map(|(_, result)| result.borrow().clone()).unwrap_or(json!({"state":"notSubmitted"}));
                    // Observe the pending native authorization record, not the UI.
                    let permissions: Vec<Value> = thread.pending_permission_requests().map(|request| {
                        let tool = request.legacy_tool_call_id().and_then(|id| thread.tool_call(id)).map(|(_, call)| {
                            json!({"toolCallId":call.id.to_string(),
                                "name":call.name.as_ref().map(|name| name.to_string()),
                                "toolName":call.tool_name.as_ref().map(|name| name.to_string()),
                                "input":call.raw_input.as_ref(),
                                "locations":call.locations.iter().map(|location| location.path.to_string_lossy().into_owned()).collect::<Vec<_>>()})
                        });
                        json!({"permissionRequestId":request.id,
                            "kind":request.legacy_kind().map(|kind| format!("{kind:?}")),
                            "legacyOptionsDebug":request.legacy_options().map(|options| format!("{options:?}")),
                            "genericRequest":request.generic_request().is_some(),
                            "allowOnceOptionId":request.legacy_options().and_then(|options| options.allow_once_option_id()).map(|id| id.0.to_string()),
                            "tool":tool})
                    }).collect();
                    json!({"source":"zed.native_agent", "sessionId":id,
                        "pendingPermissions":permissions,
                        "requestId":turn.as_ref().map(|(id, _)| id), "outcome":outcome,
                        "nativeStatus":format!("{:?}", thread.status()),
                        "waitingForConfirmation":thread.is_waiting_for_confirmation(),
                        "entryCount":thread.entries().len(),
                        "toolCallCount":thread.entries().iter().filter(|entry| matches!(entry, acp_thread::AgentThreadEntry::ToolCall(_))).count(),
                        "hadError":thread.had_error()})
                });
                let _ = reply.send(result);
            }
            NativeRequest::Respond(id, request_id, permission_id, tool_id, option_id, expected_input, reply) => {
                let execution=binding.as_ref().and_then(|b|b.execution.as_ref());
                if binding.is_some() && (!execution.is_some_and(|e|e.enabled()&&e.request_id==request_id)||task_permissions.contains(&permission_id)||task_permissions.len()>=256||expected_input.is_none()) {
                    let _ = reply.send(json!({"failure":"Task permission not authorized or already attempted"}));
                    continue;
                }
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Managed session or workspace unavailable"}); };
                    if !turn.as_ref().is_some_and(|(active_id, result)| active_id == &request_id && result.borrow()["state"] == "pending") {
                        return json!({"failure":"No matching active qualification turn"});
                    }
                    if let Some(e)=execution {
                        let Some(native)=existing.connection.thread(existing.thread.read(cx).session_id(),cx) else {return json!({"failure":"Native thread unavailable"});};
                        if !native.read(cx).ecc_task_profile_bound() || native.read(cx).ecc_validate_task_profile(e.tools(),cx).is_err(){return json!({"failure":"Native task runtime profile changed"});}
                    }
                    if execution.is_none() && option_id != "allow" { return json!({"failure":"Only one-time allow is enabled for this smoke task"}); }
                    existing.thread.update(cx, |thread, cx| {
                        let Some(request) = thread.pending_permission_requests().find(|r| json!(r.id) == json!(permission_id)) else { return json!({"failure":"Permission request is stale or unknown"}); };
                        let native_id = request.id;
                        if request.legacy_kind() != Some(AuthorizationKind::PermissionGrant) || request.generic_request().is_some() {
                            return json!({"failure":"Not a supported native permission grant"});
                        }
                        let Some(call_id) = request.legacy_tool_call_id() else { return json!({"failure":"No native tool call"}); };
                        let Some((_, call)) = thread.tool_call(call_id) else { return json!({"failure":"Native tool call unavailable"}); };
                        if call.id.to_string() != tool_id || call.authorization_id() != Some(native_id)
                            || call.status() != ToolCallStatus::WaitingForConfirmation
                            || !(if let Some(e)=execution {
                                    if call.sandbox_authorization_details.is_some()||call.sandbox_fallback_authorization_details.is_some()||call.subagent_session_info.is_some()||call.raw_input.as_ref()!=expected_input.as_ref(){false}
                                    else {
                                        call.tool_name.as_ref().zip(call.raw_input.as_ref()).and_then(|(name,input)|e.target(Path::new(&existing.root),&name.to_string(),input))
                                            .is_some_and(|target|call.locations.iter().all(|l|l.path==target))
                                    }
                                } else if plan.is_empty() { smoke_permission_allowed(&existing.root,call) }
                                else { submitted_count.checked_sub(1).and_then(|i|plan.get(i)).is_some_and(|task|planned_permission_allowed(&existing.root,task,call)) }) {
                            return json!({"failure":"Tool call identity or qualification policy rejected"});
                        }
                        let selected_id: acp::PermissionOptionId = option_id.as_str().into();
                        let Some(option) = request.legacy_options().and_then(|options| options.option_for_id(&selected_id)) else { return json!({"failure":"One-time option not offered"}); };
                        if option.kind != acp::PermissionOptionKind::AllowOnce { return json!({"failure":"Option is not AllowOnce"}); }
                        if execution.is_some(){task_permissions.insert(permission_id.clone());}
                        let outcome = SelectedPermissionOutcome::new(option.option_id.clone(), option.kind.clone());
                        thread.authorize_permission_request(native_id, outcome, cx);
                        if thread.permission_request(native_id).is_some() { return json!({"failure":"Native permission remains pending"}); }
                        json!({"source":"zed.native_agent", "permissionRequestId":permission_id, "toolCallId":tool_id, "optionId":option_id, "responded":true})
                    })
                });
                let _ = reply.send(result);
            }
            NativeRequest::Cancel(id, reply) => {
                let result = cx.update(|cx| {
                    let Some(existing) = authorized_session(&session, &workspace_store, &id, cx) else { return json!({"failure":"Managed session or workspace unavailable"}); };
                    if !turn.as_ref().is_some_and(|(_, result)| result.borrow()["state"] == "pending") {
                        return json!({"failure":"No pending qualification turn"});
                    }
                    let sid = existing.thread.read(cx).session_id().clone();
                    match existing.connection.cancel(&sid, cx) {
                        Ok(()) => json!({"cancelRequested":true}),
                        Err(_) => json!({"failure":"Native cancel request failed"}),
                    }
                });
                let _ = reply.send(result);
            }
            NativeRequest::Models(id, reply) => {
                let result = cx.update(|cx| {
                    if authorized_session(&session, &workspace_store, &id, cx).is_none() {
                        return json!({"failure":"Managed session or workspace unavailable"});
                    }
                    // Native API lists only models from authenticated visible providers.
                    let available = agent::available_native_agent(cx);
                    let models: Vec<Value> = available.models.iter().map(|m| json!({"id":m.id, "name":m.name.to_string(), "isDefault":m.is_default})).collect();
                    json!({"source":"zed.native_agent", "models":models})
                });
                let _ = reply.send(result);
            }
            NativeRequest::Current(id, reply) => {
                let task = cx.update(|cx| {
                    let existing = authorized_session(&session, &workspace_store, &id, cx)?;
                    let selector = existing.connection.model_selector(existing.thread.read(cx).session_id())?;
                    Some(selector.selected_model(cx))
                });
                let result = match task {
                    Some(task) => match task.await {
                        Ok(info) => json!({"source":"zed.native_agent", "model":model_info(&info)}),
                        Err(_) => json!({"failure":"No selected native model"}),
                    },
                    None => json!({"failure":"Managed session or workspace unavailable"}),
                };
                let _ = reply.send(result);
            }
            NativeRequest::Select(id, model_id, reply) => {
                if binding.is_some()&&model_id!="oso-router/oso/auto" {let _=reply.send(json!({"failure":"Only OSO Router model authorized"}));continue;}
                let prepared = cx.update(|cx| {
                    let existing = authorized_session(&session, &workspace_store, &id, cx)?;
                    if turn.is_some() || !existing.thread.read(cx).entries().is_empty() { return None; }
                    let available = agent::available_native_agent(cx);
                    if !available.models.iter().any(|m| m.id == model_id) { return None; }
                    let selector = existing.connection.model_selector(existing.thread.read(cx).session_id())?;
                    let task = selector.list_models(cx);
                    Some((selector, task))
                });
                let Some((selector, task)) = prepared else {
                    let _ = reply.send(json!({"failure":"Model unavailable or managed workspace/session invalid"}));
                    continue;
                };
                let models = match task.await {
                    Ok(acp_thread::AgentModelList::Flat(models)) => models,
                    Ok(acp_thread::AgentModelList::Grouped(groups)) => groups.into_iter().flat_map(|(_, models)| models).collect(),
                    Err(_) => { let _ = reply.send(json!({"failure":"Native model catalog unavailable"})); continue; }
                };
                let Some(model) = models.into_iter().find(|m| m.id.to_string() == model_id && m.disabled.is_none()) else {
                    let _ = reply.send(json!({"failure":"Requested model is not selectable"})); continue;
                };
                let task = cx.update(|cx| {
                    authorized_session(&session, &workspace_store, &id, cx)?;
                    if !agent::available_native_agent(cx).models.iter().any(|m| m.id == model_id) { return None; }
                    Some(selector.select_model(model.id, cx))
                });
                let Some(task) = task else { let _ = reply.send(json!({"failure":"Workspace/model changed"})); continue; };
                if task.await.is_err() { let _ = reply.send(json!({"failure":"Native model selection failed"})); continue; }
                let task = cx.update(|cx| selector.selected_model(cx));
                let result = match task.await {
                    Ok(info) if info.id.to_string() == model_id && info.disabled.is_none() => json!({"source":"zed.native_agent", "model":model_info(&info)}),
                    _ => json!({"failure":"Native selected model did not match request"}),
                };
                let _ = reply.send(result);
            }
            }
        }
    }).detach();
    std::thread::Builder::new().name("ecc-bridge".into()).spawn(move || {
        let stream_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        for connection in listener.incoming() {
            match connection {
                Ok(mut stream) => { let _ = serve(&mut stream, &mut requests, &token, &stream_active, &socket_binding); }
                Err(error) => {
                    log::error!("ECC bridge accept error: {error}");
                    break;
                }
            }
        }
    })?;
    log::info!("ECC bridge listening at {}", path.display());
    Ok(())
}

// Return only user-facing text and tool identities/results from the saved native messages.
// Provider reasoning, signatures, attachments and debug payloads are intentionally omitted.
fn archive_snapshot(id: &str, root: &str, saved: agent::DbThread) -> Value {
    let Ok(messages) = serde_json::to_value(&saved.messages) else { return json!({"failure":"Native message serialization failed"}); };
    let Some(messages) = messages.as_array() else { return json!({"failure":"Unexpected native message shape"}); };
    let mut entries = Vec::new();
    for message in messages {
        if let Some(user) = message.get("User") {
            let text: Vec<&str> = user["content"].as_array().into_iter().flatten().filter_map(|item| item["Text"].as_str()).collect();
            entries.push(json!({"role":"user","text":text}));
        } else if let Some(agent) = message.get("Agent") {
            let content: Vec<Value> = agent["content"].as_array().into_iter().flatten().filter_map(|item| {
                if let Some(text) = item["Text"].as_str() { Some(json!({"type":"text","text":text})) }
                else { item.get("ToolUse").map(|tool| json!({"type":"tool","id":tool["id"],"name":tool["name"]})) }
            }).collect();
            let results: Vec<Value> = agent["tool_results"].as_object().into_iter().flat_map(|map| map.iter()).map(|(id, result)| {
                json!({"id":id,"name":result["tool_name"],"isError":result["is_error"]})
            }).collect();
            entries.push(json!({"role":"assistant","content":content,"toolResults":results}));
        } else { entries.push(json!({"role":"other","omitted":true})); }
    }
    let result = json!({"source":"zed.thread_store","sessionId":id,"workspaceRoot":root,"messageCount":messages.len(),"entries":entries,"readOnly":true});
    if result.to_string().len() > 512*1024 { json!({"failure":"Archive response exceeds qualification size limit"}) } else { result }
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message}})
}

fn dispatch(line: &str, requests: &mut mpsc::Sender<NativeRequest>, token: &str, binding: &Option<TaskBinding>) -> Value {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return error(Value::Null, -32700, "Parse error"),
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || !request.get("id").is_some_and(|v| v.is_number() || v.is_string())
        || !request.get("method").is_some_and(Value::is_string) {
        return error(Value::Null, -32600, "Expected a JSON-RPC request with an id");
    }
    if let Some(b) = binding {
        let method=request["method"].as_str().unwrap_or_default();
        if !task_params_match(&request["params"],b,token) { return error(id,-32003,"Task authorization required"); }
        let execution=b.execution.as_ref();
        let extra=match method{
            "task.policy.check"=>execution.is_some_and(|e|!e.enabled()),
            "task.runtime.inspect"=>execution.is_some_and(|e|e.runtime_profile_required()),
            "model.list"|"model.current"|"model.select"=>execution.is_some_and(|e|e.runtime_profile_required()),
            "session.prompt"|"permission.respond"|"session.cancel"=>execution.is_some_and(|e|e.enabled()),
            _=>false,
        };
        if !TASK_METHODS.contains(&method)&&!extra { return error(id,-32002,"Task method not enabled"); }
        if method=="session.cancel"&&request["params"]["requestId"].as_str()!=execution.map(|e|e.request_id.as_str()){return error(id,-32003,"Task cancellation identity mismatch");}
    }
    let archive_mode = std::env::var_os("ECC_BRIDGE_ARCHIVE_SESSION").is_some();
    let continuation = archive_mode && std::env::var_os("ECC_BRIDGE_CONTINUATION").is_some();
    if continuation && !matches!(request["method"].as_str().unwrap_or_default(), "bridge.health" | "bridge.version" | "capabilities.list" | "workspace.inspect" | "thread.archive" | "session.restore" | "session.inspect" | "session.prompt" | "session.status" | "session.cancel" | "model.current" | "model.list" | "events.read") {
        return error(id,-32002,"Scoped continuation runtime");
    }
    if archive_mode && !continuation && !matches!(request["method"].as_str().unwrap_or_default(), "bridge.health" | "bridge.version" | "capabilities.list" | "workspace.inspect" | "thread.archive" | "thread.open_ui" | "thread.ui_status") {
        return error(id, -32002, "Read-only archive runtime");
    }
    let mut result = match request["method"].as_str().unwrap_or_default() {
        "task.policy.check" if binding.as_ref().and_then(|b|b.execution.as_ref()).is_some_and(|e|!e.enabled())=>{
            let e=binding.as_ref().unwrap().execution.as_ref().unwrap();
            let root=std::env::var("ECC_BRIDGE_ALLOWED_ROOT").unwrap_or_default();
            let tool=request["params"]["tool"].as_str().unwrap_or_default();
            json!({"allowedByPathPolicy":e.target(Path::new(&root),tool,&request["params"]["input"]).is_some(),"qualificationOnly":true,"permissionGranted":false})
        },
        "bridge.health" if binding.is_some() => json!({"status":"ok","pid":std::process::id(),"runtime":"zed","scope":if binding.as_ref().unwrap().execution.is_some(){"task_execution_policy"}else{"task_session_bootstrap"},"native_session_control":true,"promptEnabled":false}),
        "capabilities.list" if binding.is_some() => {
            let mut methods=TASK_METHODS.to_vec();let e=binding.as_ref().unwrap().execution.as_ref();
            if let Some(e)=e { if e.runtime_profile_required(){methods.extend(["model.list","model.current","model.select","task.runtime.inspect"]);} if e.enabled(){methods.extend(["session.prompt","permission.respond","session.cancel"])}else{methods.push("task.policy.check")} }
            json!({"methods":methods,"nativeSessionControl":true,"workspaceInspection":true,"promptEnabled":false,"permissionResponse":e.is_some_and(|e|e.enabled()),"eventPush":false,"eventDurable":false,"stage":e.map(|e|e.stage.as_str()).unwrap_or("bootstrap_only")})
        },
        "thread.open_ui" | "thread.ui_status" => {
            if request["params"]["token"].as_str() != Some(token) { return error(id,-32003,"Session authorization required"); }
            if !archive_mode || continuation { return error(id,-32002,"Scoped archive runtime required"); }
            let (Some(sid),Some(root)) = (request["params"]["sessionId"].as_str(),request["params"]["expectedRoot"].as_str()) else { return error(id,-32602,"sessionId and expectedRoot required"); };
            let (reply,receive) = sync_mpsc::sync_channel(1);
            if requests.try_send(NativeRequest::UiAudit(sid.to_owned(),root.to_owned(),request["method"]=="thread.open_ui",reply)).is_err() { return error(id,-32001,"Native application unavailable or busy"); }
            match receive.recv_timeout(Duration::from_secs(15)) {
                Ok(result) if result.get("failure").is_some() => return error(id,-32002,result["failure"].as_str().unwrap_or("UI audit rejected")),
                Ok(result) => result,
                Err(_) => return error(id,-32001,"Native UI request timed out; inspect before retry"),
            }
        }
        "thread.archive" => {
            if request["params"]["token"].as_str() != Some(token) { return error(id,-32003,"Session authorization required"); }
            if !archive_mode && std::env::var_os("ECC_BRIDGE_PLAN").is_none() { return error(id,-32002,"Archive mode is not enabled"); }
            let Some(sid) = request["params"]["sessionId"].as_str() else { return error(id,-32602,"sessionId required"); };
            let (reply, receive) = sync_mpsc::sync_channel(1);
            if requests.try_send(NativeRequest::Archive(sid.to_owned(), reply)).is_err() { return error(id,-32001,"Native application unavailable or busy"); }
            match receive.recv_timeout(Duration::from_secs(15)) {
                Ok(result) if result.get("failure").is_some() => return error(id,-32002,result["failure"].as_str().unwrap_or("Archive rejected")),
                Ok(result) => result,
                Err(_) => return error(id,-32001,"Native archive request timed out"),
            }
        }
        "bridge.health" if continuation => json!({"status":"ok","pid":std::process::id(),"runtime":"zed","scope":"native_continuation_only","native_session_control":true,"promptEnabled":true}),
        "capabilities.list" if continuation => json!({"methods":["bridge.health","bridge.version","capabilities.list","workspace.inspect","thread.archive","session.restore","session.inspect","session.prompt","session.status","session.cancel","model.current","model.list","events.read","events.subscribe"],"nativeSessionControl":true,"archiveRead":true,"promptEnabled":true,"promptScope":"fixed_text_followup","permissionResponse":false,"eventPush":true,"eventDurable":false}),
        "session.restore" => {
            if request["params"]["token"].as_str() != Some(token) { return error(id,-32003,"Session authorization required"); }
            if !continuation { return error(id,-32002,"Continuation mode not enabled"); }
            let (Some(sid),Some(root)) = (request["params"]["sessionId"].as_str(),request["params"]["expectedRoot"].as_str()) else { return error(id,-32602,"sessionId and expectedRoot required"); };
            let (reply,receive) = sync_mpsc::sync_channel(1);
            if requests.try_send(NativeRequest::Restore(sid.to_owned(),root.to_owned(),reply)).is_err() { return error(id,-32001,"Native application unavailable or busy"); }
            match receive.recv_timeout(Duration::from_secs(15)) {
                Ok(result) if result.get("failure").is_some() => return error(id,-32002,result["failure"].as_str().unwrap_or("Restore rejected")),
                Ok(result) => result,
                Err(_) => return error(id,-32001,"Native restore timed out; inspect before retry"),
            }
        }
        "bridge.health" if archive_mode => json!({"status":"ok","pid":std::process::id(),"runtime":"zed","scope":"read_only_archive","native_session_control":false,"promptEnabled":false}),
        "capabilities.list" if archive_mode => json!({"methods":["bridge.health","bridge.version","capabilities.list","workspace.inspect","thread.archive","thread.open_ui","thread.ui_status"],"nativeSessionControl":false,"promptEnabled":false,"archiveRead":true,"nativeUiAudit":true}),
        "bridge.health" if std::env::var_os("ECC_BRIDGE_PLAN").is_some() => json!({"status":"ok","pid":std::process::id(),"runtime":"zed","scope":"approved_text_file_plan","native_session_control":true,"promptEnabled":true}),
        "capabilities.list" if std::env::var_os("ECC_BRIDGE_PLAN").is_some() => json!({"methods":METHODS.iter().copied().chain(std::iter::once("thread.archive")).collect::<Vec<_>>(),"nativeSessionControl":true,"promptEnabled":true,"promptScope":"approved_text_file_plan","permissionResponse":"allow_once_current_task_only","eventPush":true,"eventDurable":false}),
        "bridge.health" => json!({"status":"ok", "pid":std::process::id(),
            "runtime":"zed", "scope":"native_prompt_smoke_only", "native_session_control":true, "promptEnabled":true}),
        "bridge.version" => json!({"protocolVersion":PROTOCOL,"zedVersion":env!("CARGO_PKG_VERSION")}),
        "capabilities.list" => json!({"methods":METHODS,"nativeSessionControl":true,"workspaceControl":false,"workspaceInspection":true,"modelSelection":true,"promptEnabled":true,"promptScope":"fixed_smoke_task", "permissionResponse":"allow_once_smoke_paths_only","eventCapture":"native_subscription_cursor_read","eventPush":true,"eventDurable":false}),
        "workspace.inspect" => {
            let expected = match request.get("params").and_then(|p| p.get("expectedRoot")) {
                None => None,
                Some(Value::String(root)) if Path::new(root).is_absolute() => Some(root),
                _ => return error(id, -32602, "expectedRoot must be an absolute path"),
            };
            let (reply, receive) = sync_mpsc::sync_channel(1);
            if requests.try_send(NativeRequest::Workspace(reply)).is_err() {
                return error(id, -32001, "Native application unavailable or busy");
            }
            let mut snapshot = match receive.recv_timeout(Duration::from_secs(2)) {
                Ok(snapshot) => snapshot,
                Err(_) => return error(id, -32001, "Native workspace inspection timed out"),
            };
            if let Some(expected) = expected {
                let matches = snapshot["workspaces"].as_array().map_or(0, |workspaces| {
                    workspaces.iter().filter(|workspace| {
                        workspace["local"] == true && workspace["visibleRoots"] == json!([expected])
                    }).count()
                });
                snapshot["expectedRoot"] = json!(expected);
                snapshot["matchingWorkspaceCount"] = json!(matches);
                snapshot["uniqueMatch"] = json!(matches == 1);
            }
            snapshot
        }
        "session.create" | "session.inspect" | "task.runtime.inspect" | "model.list" | "model.select" | "model.current" | "session.prompt" | "session.status" | "session.cancel" | "permission.respond" | "events.read" => {
            if request.get("params").and_then(|p| p.get("token")).and_then(Value::as_str) != Some(token) {
                return error(id, -32003, "Session authorization required");
            }
            let (reply, receive) = sync_mpsc::sync_channel(1);
            let native_request = if request["method"] == "session.create" {
                match request.get("params").and_then(|p| p.get("expectedRoot")).and_then(Value::as_str) {
                    Some(root) if Path::new(root).is_absolute() => NativeRequest::Create(root.to_owned(), reply),
                    _ => return error(id, -32602, "expectedRoot must be an absolute path"),
                }
            } else {
                match request.get("params").and_then(|p| p.get("sessionId")).and_then(Value::as_str) {
                    Some(value) if !value.is_empty() => match request["method"].as_str().unwrap_or_default() {
                        "session.prompt" => {
                            match (request["params"]["requestId"].as_str(), request["params"]["prompt"].as_str()) {
                                (Some(request_id), Some(prompt)) => NativeRequest::Prompt(value.to_owned(), request_id.to_owned(), prompt.to_owned(), reply),
                                _ => return error(id, -32602, "requestId and prompt required"),
                            }
                        }
                        "permission.respond" => {
                            match (request["params"]["requestId"].as_str(), request["params"]["permissionRequestId"].as_str(), request["params"]["toolCallId"].as_str(), request["params"]["optionId"].as_str()) {
                                (Some(turn), Some(permission), Some(tool), Some(option)) => NativeRequest::Respond(value.to_owned(), turn.to_owned(), permission.to_owned(), tool.to_owned(), option.to_owned(), request["params"].get("expectedInput").cloned(), reply),
                                _ => return error(id, -32602, "requestId, permissionRequestId, toolCallId and optionId required"),
                            }
                        }
                        "events.read" => match request["params"]["after"].as_u64() {
                            Some(after) => NativeRequest::Events(value.to_owned(), after, reply),
                            None => return error(id, -32602, "Nonnegative integer event cursor required"),
                        },
                        "session.status" => NativeRequest::Status(value.to_owned(), reply),
                        "session.cancel" => NativeRequest::Cancel(value.to_owned(), reply),
                        "model.list" => NativeRequest::Models(value.to_owned(), reply),
                        "model.current" => NativeRequest::Current(value.to_owned(), reply),
                        "task.runtime.inspect" => NativeRequest::RuntimeInspect(value.to_owned(), reply),
                        "model.select" => match request.get("params").and_then(|p| p.get("modelId")).and_then(Value::as_str) {
                            Some(model) if !model.is_empty() => NativeRequest::Select(value.to_owned(), model.to_owned(), reply),
                            _ => return error(id, -32602, "modelId required"),
                        },
                        _ => NativeRequest::Inspect(value.to_owned(), reply),
                    },
                    _ => return error(id, -32602, "sessionId required"),
                }
            };
            if requests.try_send(native_request).is_err() { return error(id, -32001, "Native application unavailable or busy"); }
            match receive.recv_timeout(Duration::from_secs(15)) {
                Ok(result) if result.get("failure").is_some() => return error(id, -32002, result["failure"].as_str().unwrap_or("Native request rejected")),
                Ok(result) => result,
                Err(_) => return error(id, -32001, "Native request timed out; inspect and reconcile, do not replay"),
            }
        }
        _ => return error(id, -32601, "Method not found"),
    };
    if let Some(b)=binding {
        // Keep events.read in the existing exact event page shape; task identity was
        // verified on the request and the response is bound to the authenticated socket.
        if request["method"]!="events.read" { decorate_task(&mut result,b); }
    }
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

// A single dedicated writer owns the subscription socket; command RPCs retain their own connection.
struct StreamGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
impl Drop for StreamGuard {
    fn drop(&mut self) { self.0.store(false, std::sync::atomic::Ordering::Release); }
}
fn subscribe_socket(stream: &mut UnixStream, request: &Value, requests: &mut mpsc::Sender<NativeRequest>, token: &str, active: &std::sync::Arc<std::sync::atomic::AtomicBool>) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    if std::env::var_os("ECC_BRIDGE_TASK_BINDING").is_some() { return writeln!(stream,"{}",error(id,-32002,"Task bootstrap uses cursor reads only")); }
    if std::env::var_os("ECC_BRIDGE_ARCHIVE_SESSION").is_some() && std::env::var_os("ECC_BRIDGE_CONTINUATION").is_none() { return writeln!(stream,"{}",error(id,-32002,"Read-only archive runtime")); }
    if request["jsonrpc"] != "2.0" || !(id.is_number() || id.is_string()) {
        return writeln!(stream,"{}",error(Value::Null,-32600,"Expected a JSON-RPC request with an id"));
    }
    if request["params"]["token"].as_str() != Some(token) {
        return writeln!(stream,"{}",error(id,-32003,"Session authorization required"));
    }
    let (Some(session), Some(after)) = (request["params"]["sessionId"].as_str(),request["params"]["after"].as_u64()) else {
        return writeln!(stream,"{}",error(id,-32602,"sessionId and nonnegative cursor required"));
    };
    if session.is_empty() { return writeln!(stream,"{}",error(id,-32602,"sessionId required")); }
    if active.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err() {
        return writeln!(stream,"{}",error(id,-32001,"Event subscriber already active"));
    }
    let guard = StreamGuard(active.clone());
    let (sender, events) = sync_mpsc::sync_channel(4096);
    let (reply, receive) = sync_mpsc::sync_channel(1);
    if requests.try_send(NativeRequest::Subscribe(session.to_owned(),after,sender,reply)).is_err() {
        return writeln!(stream,"{}",error(id,-32001,"Native application unavailable or busy"));
    }
    let result = match receive.recv_timeout(Duration::from_secs(15)) {
        Ok(result) if result.get("failure").is_some() => return writeln!(stream,"{}",error(id,-32002,result["failure"].as_str().unwrap_or("Subscription rejected"))),
        Ok(result) => result,
        Err(_) => return writeln!(stream,"{}",error(id,-32001,"Native subscription timed out")),
    };
    let mut writer = stream.try_clone()?;
    let session = session.to_owned();
    std::thread::Builder::new().name("ecc-event-stream".into()).spawn(move || {
        let _guard = guard;
        if writeln!(writer,"{}",json!({"jsonrpc":"2.0","id":id,"result":result})).is_err() { return; }
        loop {
            let message = match events.recv_timeout(Duration::from_secs(1)) {
                Ok(event) => json!({"jsonrpc":"2.0","method":"events.event","params":event}),
                Err(sync_mpsc::RecvTimeoutError::Timeout) => json!({"jsonrpc":"2.0","method":"events.heartbeat","params":{"sessionId":session}}),
                Err(sync_mpsc::RecvTimeoutError::Disconnected) => break,
            };
            if writeln!(writer,"{message}").is_err() { break; }
        }
    })?;
    Ok(())
}
fn serve(stream: &mut UnixStream, requests: &mut mpsc::Sender<NativeRequest>, token: &str, active: &std::sync::Arc<std::sync::atomic::AtomicBool>, binding: &Option<TaskBinding>) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut line = String::new();
    let count = BufReader::new(&mut *stream).take(MAX_REQUEST + 1).read_line(&mut line)?;
    if count == 0 { return Ok(()); }
    if count as u64 <= MAX_REQUEST && line.ends_with('\n') {
        if let Ok(request) = serde_json::from_str::<Value>(&line) {
            if request["method"] == "events.subscribe" { return subscribe_socket(stream,&request,requests,token,active); }
        }
    }
    let response = if count as u64 > MAX_REQUEST || !line.ends_with('\n') {
        error(Value::Null, -32600, "Expected one newline-terminated request of at most 16 KiB")
    } else {
        dispatch(&line, requests, token, binding)
    };
    writeln!(stream, "{response}")?;
    Ok(())
}
