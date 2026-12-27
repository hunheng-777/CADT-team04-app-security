// All server and AI text is inserted with textContent, so it is always shown as plain text (prevents XSS).
const $ = (id) => document.getElementById(id);

async function call(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let body = null;
  try { body = await res.json(); } catch (e) { /* empty body */ }
  return { status: res.status, body };
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function showLogin(message) {
  $("app-view").hidden = true;
  $("user-box").hidden = true;
  $("login-view").hidden = false;
  $("login-error").textContent = message || "";
}

function fillList(listId, items, build, emptyText) {
  const list = $(listId);
  list.replaceChildren();
  if (!items.length) {
    const li = el("li", emptyText, "empty");
    list.append(li);
    return;
  }
  items.forEach((item) => list.append(build(item)));
}

async function loadDashboard() {
  const me = await call("/bff/whoami");
  if (me.status !== 200) return showLogin();
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  $("user-box").hidden = false;
  $("user-name").textContent = me.body.sub;

  const profile = await call("/bff/profile");
  const dl = $("profile");
  dl.replaceChildren();
  if (profile.status === 200) {
    [["Name", profile.body.full_name], ["Email", profile.body.email], ["National ID", profile.body.national_id]]
      .forEach(([k, v]) => { dl.append(el("dt", k), el("dd", v)); });
  } else if (profile.status === 404) {
    dl.append(el("dd", "No profile yet.", "empty"));
  } else {
    dl.append(el("dd", "Profile is unavailable right now.", "empty"));
  }

  const accounts = await call("/bff/accounts");
  fillList("accounts", accounts.status === 200 ? accounts.body.accounts : [], (a) => {
    const li = el("li");
    li.append(el("span", a.account_no), el("strong", a.balance + " " + a.currency));
    return li;
  }, accounts.status === 200 ? "You have no accounts yet." : "Accounts are unavailable right now.");

  const apps = await call("/bff/applications");
  fillList("applications", apps.status === 200 ? apps.body.applications : [], (a) => {
    const li = el("li");
    li.append(el("span", a.id + "  " + a.title), el("span", a.status));
    return li;
  }, apps.status === 200 ? "You have no applications." : "Applications are unavailable right now.");
}

function addMessage(kind, text, notice) {
  const box = el("div", text, "msg " + kind);
  if (notice) box.append(el("span", notice, "notice"));
  $("log").append(box);
  $("log").scrollTop = $("log").scrollHeight;
}

// Team 10 status codes: 200 answer, 202 answer + approval reference, 403 blocked,
// 401 sign in again, 429 wait, 503 unavailable.
function showChatResult({ status, body }) {
  const answer = body && body.answer;
  const notice = body && body.notice;
  if (status === 200) return addMessage("bot", answer, notice);
  if (status === 202) {
    const ref = body && body.approval ? body.approval.id : "";
    return addMessage("bot", answer + "\nReference: " + ref + " (a supervisor must approve this first)", notice);
  }
  if (status === 403) return addMessage("blocked", (body && body.error && body.error.message) || "Request blocked.");
  if (status === 401) { showLogin("Your session ended. Please sign in again."); return; }
  if (status === 429) return addMessage("blocked", "Please wait a minute.");
  addMessage("blocked", "Assistant unavailable.");
}

$("login").addEventListener("click", async () => {
  const token = $("token").value.trim();
  const r = await call("/session", { method: "POST", body: JSON.stringify({ token }) });
  if (r.status === 200) { $("token").value = ""; loadDashboard(); }
  else showLogin("Sign-in failed: the token is invalid, expired or not allowed.");
});

$("logout").addEventListener("click", async () => {
  await call("/session", { method: "DELETE" });
  $("log").replaceChildren();
  showLogin();
});

$("chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = $("message").value.trim();
  if (!message) return;
  $("message").value = "";
  addMessage("me", message);
  $("send").disabled = true;
  showChatResult(await call("/bff/chat", { method: "POST", body: JSON.stringify({ message }) }));
  $("send").disabled = false;
});

loadDashboard();
