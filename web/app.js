(() => {
  const $ = (id) => document.getElementById(id);

  const ROOMS = [
    { id: "group", label: "Общий чат", icon: "#", role: "Вся команда", desc: "L1, L2, L3 и Присмотрщик · эскалации, заявки и общий контекст." },
    { id: "dm:L1", agentId: "L1", label: "L1 Сканер", icon: "L1", role: "Поток логов", desc: "Первичный разбор потоков логов, фильтрация шума и передача сигналов в L2." },
    { id: "dm:L2", agentId: "L2", label: "L2 Тактик", icon: "L2", role: "Диагностика", desc: "Межсервисная диагностика, проверка CGNAT и выборочный аудит тихих окон L1." },
    { id: "dm:L3", agentId: "L3", label: "L3 Стратег", icon: "L3", role: "Доступ и решения", desc: "Полный доступ на чтение и выполнение команд после APPROVE Присмотрщика." },
    { id: "dm:overseer", agentId: "overseer", label: "Присмотрщик", icon: "QA", role: "Надзор и вето", desc: "Независимый аудит заявок L3, вердикты APPROVE / REVISE / VETO и контроль безопасности." },
  ];

  const SENDER_META = {
    L1: { name: "L1 Сканер", icon: "L1", role: "L1" },
    L2: { name: "L2 Тактик", icon: "L2", role: "L2" },
    L3: { name: "L3 Стратег", icon: "L3", role: "L3" },
    overseer: { name: "Присмотрщик", icon: "QA", role: "overseer" },
    owner: { name: "Вы", icon: "ВЫ", role: "owner" },
    system: { name: "Система", icon: "SYS", role: "system" },
  };

  const PROVIDER_LOGOS = {
    deepseek: { name: "DeepSeek", logo: "/static/logos/deepseek.svg" },
    anthropic: { name: "Anthropic Claude", logo: "/static/logos/anthropic.svg" },
    zai: { name: "Z.ai GLM", logo: "/static/logos/zai.svg" },
    openai: { name: "OpenAI", logo: "/static/logos/openai.svg", mono: true },
    google: { name: "Google Gemini", logo: "/static/logos/google.svg" },
    xai: { name: "xAI Grok", logo: "/static/logos/xai.svg", mono: true },
    qwen: { name: "Qwen", logo: "/static/logos/qwen.svg" },
    meta: { name: "Meta Llama", logo: "/static/logos/meta.svg" },
    mistral: { name: "Mistral", logo: "/static/logos/mistral.svg" },
  };

  function getProviderMeta(model) {
    const m = String(model || "").toLowerCase();
    if (!m) return null;
    if (m.includes("deepseek")) return { id: "deepseek", ...PROVIDER_LOGOS.deepseek };
    if (m.includes("anthropic") || m.includes("claude")) return { id: "anthropic", ...PROVIDER_LOGOS.anthropic };
    if (m.includes("z-ai") || m.includes("zhipu") || m.includes("glm")) return { id: "zai", ...PROVIDER_LOGOS.zai };
    if (m.includes("openai") || m.includes("gpt") || m.startsWith("o1") || m.startsWith("o3")) return { id: "openai", ...PROVIDER_LOGOS.openai };
    if (m.includes("google") || m.includes("gemini") || m.includes("gemma")) return { id: "google", ...PROVIDER_LOGOS.google };
    if (m.includes("x-ai") || m.includes("grok")) return { id: "xai", ...PROVIDER_LOGOS.xai };
    if (m.includes("qwen")) return { id: "qwen", ...PROVIDER_LOGOS.qwen };
    if (m.includes("meta") || m.includes("llama")) return { id: "meta", ...PROVIDER_LOGOS.meta };
    if (m.includes("mistral")) return { id: "mistral", ...PROVIDER_LOGOS.mistral };
    return null;
  }

  function makeProviderImg(prov) {
    const img = document.createElement("img");
    img.className = "provider-logo-img" + (prov.mono ? " is-mono" : "");
    img.src = prov.logo;
    img.alt = prov.name;
    img.loading = "lazy";
    img.decoding = "async";
    return img;
  }

  function isAgentBusy(ag) {
    return ["thinking", "working", "busy", "running"].includes(String(ag?.status || "").toLowerCase());
  }

  function makeStatusLamp(ag) {
    const busy = isAgentBusy(ag);
    const dot = el("span", "status-dot" + (busy ? " is-busy" : ""));
    dot.title = busy ? "Работает / думает" : "Ожидает";
    return dot;
  }

  function makeAgentAvatar(agentId, fallbackText, opts = {}) {
    const { size = "", showTag = true, role = agentId } = opts;
    const cls = ["avatar", size ? `avatar-${size}` : ""].filter(Boolean).join(" ");
    const av = el("span", cls);
    if (role) av.dataset.role = role;

    const ag = agentId ? state.agents.find((a) => a.agent_id === agentId) : null;
    const prov = ag ? getProviderMeta(ag.model) : null;
    if (prov) {
      av.classList.add("has-logo");
      av.dataset.provider = prov.id;
      av.title = `${agentId} · ${prov.name} (${ag.model})`;
      av.append(makeProviderImg(prov));
      if (showTag && fallbackText) {
        av.append(el("span", "avatar-tag", fallbackText));
      }
    } else {
      av.textContent = fallbackText || "";
    }
    return av;
  }

  const LS_KEY = "black-ice-arctic-ui-v4";
  const uiPrefs = loadPrefs();

  const state = {
    mode: "active",
    openrouter_enabled: false,
    agents: [],
    budget: { cost_usd: 0, limit_usd: 2.0, prompt_tokens: 0, completion_tokens: 0, limit_hit: false },
    nodes: [],
    proposals: [],
    activity: [],
    tg_outbox: [],
    prompts: {},
    tg_configured: false,
    secrets: {
      openrouter_configured: false,
      openrouter_mask: "",
      ingest_configured: false,
      ingest_mask: "",
      telegram_configured: false,
      telegram_chat_id: "",
      daily_budget_usd: 2.0,
    },
    messagesByChannel: { group: [], "dm:L1": [], "dm:L2": [], "dm:L3": [], "dm:overseer": [] },
    logs: [],
    currentView: "chat", // chat | logs | ops | nodes | agents
    currentChannel: "group",
    importantOnly: false,
    filesOnly: false,
    activityFilter: "all",
    opsTab: "activity", // activity | proposals | tg
    opsTypeFilter: "all",
    opsQuery: "",
    logFilter: { query: "", level: "all", node: "all", service: "all", order: "new" },
    pendingFiles: [],
    sending: false,
    wsOnline: false,
    renderedChannel: null,
    renderedMsgIds: new Set(),
    unseenCount: 0,
  };

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(LS_KEY);
      if (raw) return JSON.parse(raw);
    } catch {}
    return { theme: "arctic", note: "", pins: [] };
  }

  function savePrefs() {
    try {
      localStorage.setItem(LS_KEY, JSON.stringify(uiPrefs));
      return true;
    } catch {
      return false;
    }
  }

  function el(tag, className = "", text = "") {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== "" && text !== null && text !== undefined) node.textContent = String(text);
    return node;
  }

  function fmtTime(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      if (!Number.isNaN(d.getTime())) {
        return d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
      }
    } catch {}
    return String(iso).slice(11, 19);
  }

  function fmtDateTime(iso) {
    if (!iso) return "";
    return String(iso).replace("T", " ").slice(0, 19);
  }

  function fmtSmartTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return fmtDateTime(iso);
    const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diffSec < 0) return fmtDateTime(iso);
    if (diffSec < 60) return "только что";
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin} мин назад`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr} ч назад`;
    const dd = String(d.getDate()).padStart(2, "0");
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const yyyy = d.getFullYear();
    const hh = String(d.getHours()).padStart(2, "0");
    const mi = String(d.getMinutes()).padStart(2, "0");
    return `${dd}.${mm}.${yyyy} ${hh}:${mi}`;
  }

  function makeTimeEl(iso) {
    const t = el("time", "", fmtSmartTime(iso));
    t.title = fmtDateTime(iso);
    return t;
  }

  function fmtSize(bytes) {
    if (bytes >= 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + " МБ";
    if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " КБ";
    return bytes + " Б";
  }

  function toast(text) {
    const box = $("toasts");
    const item = el("div", "toast", text);
    box.append(item);
    setTimeout(() => item.remove(), 4200);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("Unauthorized");
    }
    if (!res.ok) {
      const errTxt = await res.text();
      throw new Error(errTxt || `HTTP ${res.status}`);
    }
    return res.json();
  }

  function openModal(title, ...nodes) {
    $("modalTitle").textContent = title;
    $("modalBody").replaceChildren(...nodes);
    if (!$("dialog").open) $("dialog").showModal();
  }

  // ---------- Theme & Preferences ----------
  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const sel = $("themeSelect");
    if (sel) sel.value = theme;
    uiPrefs.theme = theme;
    savePrefs();
  }

  function applySidebars() {
    const grid = $("mainGrid");
    if (!grid) return;
    const hideLeft = Boolean(uiPrefs.hideLeft);
    const hideRight = Boolean(uiPrefs.hideRight);
    grid.classList.toggle("hide-left", hideLeft);
    grid.classList.toggle("hide-right", hideRight);
    const lb = $("toggleLeftBtn");
    const rb = $("toggleRightBtn");
    if (lb) lb.setAttribute("aria-pressed", String(hideLeft));
    if (rb) rb.setAttribute("aria-pressed", String(hideRight));
  }

  // ---------- Top Bar & Sidebar ----------
  function renderTopBar() {
    document.querySelectorAll(".mode-pill").forEach((btn) => {
      const m = btn.dataset.mode;
      btn.classList.toggle("is-active", m === state.mode && m !== "paused");
      btn.classList.toggle("is-paused", m === state.mode && m === "paused");
    });

    const cost = Number(state.budget.cost_usd || 0);
    const lim = Number(state.budget.limit_usd || 2.0);
    const pct = Math.min(100, Math.round((cost / Math.max(lim, 0.01)) * 100));
    $("budgetText").textContent = `$${cost.toFixed(3)} / $${lim.toFixed(2)}`;
    const bar = $("budgetBar");
    bar.style.width = `${pct}%`;
    bar.style.background = pct >= 90 ? "var(--danger)" : pct >= 65 ? "var(--warn)" : "var(--hot)";

    const online = state.nodes.filter((n) => n.status === "online").length;
    const total = state.nodes.length;
    $("nodesSummary").textContent = `${online}/${total} узлов · ${state.wsOnline ? "WS" : "poll"}`;
    const dot = $("wsDot");
    dot.className = "dot" + (!state.wsOnline ? " is-warn" : online === 0 ? " is-off" : "");

    $("cntLogs").textContent = String(state.logs.length);
    const pendingProps = state.proposals.filter((p) => ["pending", "revised"].includes(p.status)).length;
    $("cntProposals").textContent = String(pendingProps || state.proposals.length);
    $("cntNodes").textContent = `${online}/${total}`;
  }

  function renderNav() {
    document.querySelectorAll(".workflow-dock").forEach((btn) => {
      const active = state.currentView === btn.dataset.view;
      btn.setAttribute("aria-current", active ? "true" : "false");
    });

    const roomsEl = $("rooms");
    roomsEl.replaceChildren();
    const agentsById = Object.fromEntries(state.agents.map((a) => [a.agent_id, a]));

    ROOMS.forEach((r) => {
      const btn = el("button", "room");
      btn.type = "button";
      btn.setAttribute("aria-current", state.currentView === "chat" && state.currentChannel === r.id ? "true" : "false");

      const av = makeAgentAvatar(r.agentId, r.icon, { role: r.agentId || "" });

      const wrap = el("span", "room-label");
      const title = el("strong", "", r.label);
      const ag = r.agentId ? agentsById[r.agentId] : null;
      if (ag) {
        title.append(makeStatusLamp(ag));
      }
      const subText = ag
        ? `${isAgentBusy(ag) ? "работает · " : ""}${Math.round((ag.context_tokens / Math.max(ag.context_limit, 1)) * 100)}% · ${ag.model.split("/").pop()}`
        : r.role;
      wrap.append(title, el("small", "", subText));
      btn.append(av, wrap);
      btn.onclick = () => switchToChat(r.id);
      roomsEl.append(btn);
    });
  }

  function renderRightRail() {
    const teamBox = $("teamMini");
    teamBox.replaceChildren();
    state.agents.forEach((ag) => {
      const pct = Math.min(100, Math.round((ag.context_tokens / Math.max(ag.context_limit, 1)) * 100));
      const row = el("div", "agent-mini");
      const head = el("div", "agent-mini-head");
      const leftWrap = el("span", "provider-inline");
      leftWrap.append(
        makeAgentAvatar(ag.agent_id, ag.agent_id, { size: "sm", showTag: false, role: ag.agent_id }),
        makeStatusLamp(ag),
        el("strong", "", `${ag.agent_id} · ${isAgentBusy(ag) ? "работает" : "ожидает"}`)
      );
      const right = el("span", "mono muted", `${(ag.context_tokens / 1000).toFixed(1)}k / ${Math.round(ag.context_limit / 1000)}k`);
      head.append(leftWrap, right);
      const mod = el("div", "agent-mini-model", ag.model);
      const bar = el("div", "ctx-bar");
      const fill = el("i", pct >= 85 ? "danger" : pct >= 65 ? "warn" : "");
      fill.style.width = `${pct}%`;
      bar.append(fill);
      row.append(head, mod, bar);
      teamBox.append(row);
    });

    const online = state.nodes.filter((n) => n.status === "online").length;
    const pendingProps = state.proposals.filter((p) => ["pending", "revised"].includes(p.status)).length;
    const executedProps = state.proposals.filter((p) => p.status === "executed").length;
    $("opsHead").textContent = `Режим: ${state.mode.toUpperCase()}`;
    $("opsDesc").textContent = state.openrouter_enabled
      ? "OpenRouter активен. Все изменения L3 проходят проверку Присмотрщика."
      : "OpenRouter API-ключ не задан. Добавь его в Настройках (шестерёнка сверху).";
    $("opsStats").replaceChildren(
      el("div", "", `Узлы онлайн: ${online} из ${state.nodes.length}`),
      el("div", "", `Заявки: ${pendingProps} ждут · ${executedProps} выполнено`),
      el("div", "", `Событий ИИ: ${state.activity.length} · TG: ${state.tg_outbox.length}`),
      el("div", "", `Токены сегодня: ${((state.budget.prompt_tokens || 0) / 1000).toFixed(0)}k in / ${((state.budget.completion_tokens || 0) / 1000).toFixed(0)}k out`)
    );

    const pinsBox = $("pinsList");
    pinsBox.replaceChildren();
    if (!uiPrefs.pins || !uiPrefs.pins.length) {
      pinsBox.append(el("p", "", "Закрепи важное сообщение в чате, чтобы быстро вернуться к нему."));
    } else {
      uiPrefs.pins.slice(-8).reverse().forEach((pin) => {
        const b = el("button", "ghost pin-btn", `${pin.sender} · ${pin.snippet}`);
        b.type = "button";
        b.onclick = async () => {
          await switchToChat(pin.channel);
          const target = $("messages").querySelector(`[data-msg-id="${pin.id}"]`);
          if (target) {
            target.scrollIntoView({ block: "center" });
            target.animate([{ background: "var(--raised)" }, { background: "transparent" }], 1400);
          }
        };
        pinsBox.append(b);
      });
    }
  }

  // ---------- Chat View ----------
  async function switchToChat(channel) {
    state.currentView = "chat";
    state.currentChannel = channel;
    $("workflow").hidden = true;
    $("chatPane").hidden = false;

    const r = ROOMS.find((x) => x.id === channel) || ROOMS[0];
    const ag = r.agentId ? state.agents.find((a) => a.agent_id === r.agentId) : null;
    $("roomType").textContent = channel === "group" ? "Канал · Командный разбор" : `Личный чат · ${r.role}`;
    $("roomTitle").textContent = r.label;
    $("roomDescription").textContent = r.desc;
    const badge = $("roomModelBadge");
    const prov = ag ? getProviderMeta(ag.model) : null;
    if (ag && prov) {
      badge.className = "badge has-provider";
      badge.replaceChildren(makeProviderImg(prov), el("span", "", ag.model));
    } else {
      badge.className = "badge";
      badge.textContent = ag ? ag.model : `${state.agents.length} агента`;
    }
    $("draft").placeholder = channel === "group"
      ? "Напиши в общий чат (упомяни @L3, @overseer или @all; Enter - отправить)"
      : `Сообщение для ${r.label} (Enter - отправить, Shift+Enter - перенос)`;

    const sel = $("targetSelect");
    sel.replaceChildren();
    if (channel === "group") {
      [
        ["all", "Авто / по упоминанию"],
        ["L3", "@L3 Стратег"],
        ["overseer", "@overseer Присмотрщик"],
        ["L2", "@L2 Тактик"],
        ["L1", "@L1 Сканер"],
        ["everyone", "@all Вся команда"],
      ].forEach(([v, t]) => sel.append(new Option(t, v)));
      sel.disabled = false;
    } else {
      sel.append(new Option(r.label, r.agentId || "L3"));
      sel.disabled = true;
    }

    renderNav();
    await loadChannelMessages(channel);
  }

  async function loadChannelMessages(channel) {
    try {
      const data = await api(`/api/messages?channel=${encodeURIComponent(channel)}&limit=180`);
      state.messagesByChannel[channel] = data.messages || [];
      if (state.currentView === "chat" && state.currentChannel === channel) {
        renderMessages();
      }
    } catch (e) {
      toast("Ошибка загрузки сообщений: " + e.message);
    }
  }

  const CMD_LINE_RE = /^\s*(?:\$\s+|(?:sudo\s+)?(?:systemctl|fail2ban-client|journalctl|grep|egrep|sed|awk|cp|mv|rm|mkdir|cat|head|tail|ls|pm2|curl|nginx|python3?|\/venv\/bin\/python|apt-get|dpkg|ufw|iptables|ss|netstat|sqlite3|psql|bash|sh|ssh|scp|chmod|chown|echo|TS=|BACKUP_DIR=|SSH_CLIENT=|SSH_CONNECTION=)\b)/;

  function makeCmdLine(cmdText) {
    const clean = cmdText.replace(/^\s*\$\s+/, "");
    const row = el("div", "cmd-line");
    row.append(el("span", "cmd-prompt", "$"), el("code", "cmd-code", clean));
    const btn = el("button", "cmd-copy", "копия");
    btn.type = "button";
    btn.onclick = () => {
      navigator.clipboard?.writeText(clean);
      toast("Команда скопирована");
    };
    row.append(btn);
    return row;
  }

  function appendInlineRich(parent, text) {
    const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\[(?:APPROVE|REVISE|VETO|exit=\d+|executed|exec_failed|DRY-RUN[^\]]*)\])/g;
    let last = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) parent.append(document.createTextNode(text.slice(last, m.index)));
      const tok = m[0];
      if (tok.startsWith("`") && tok.endsWith("`")) {
        parent.append(el("code", "inline-code", tok.slice(1, -1)));
      } else if (tok.startsWith("**") && tok.endsWith("**")) {
        parent.append(el("strong", "", tok.slice(2, -2)));
      } else if (tok === "[APPROVE]" || tok === "[exit=0]" || tok === "[executed]") {
        parent.append(el("span", "tok-ok", tok));
      } else if (tok === "[REVISE]" || tok.startsWith("[DRY-RUN")) {
        parent.append(el("span", "tok-warn", tok));
      } else {
        parent.append(el("span", "tok-bad", tok));
      }
      last = re.lastIndex;
    }
    if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
  }

  function renderRichText(container, rawText) {
    container.replaceChildren();
    const text = String(rawText || "");
    if (!text) return;

    const parts = text.split(/```(?:[a-zA-Z0-9_-]+)?\n?([\s\S]*?)```/g);
    parts.forEach((part, idx) => {
      if (idx % 2 === 1) {
        container.append(el("pre", "code-block", part.replace(/\n$/, "")));
        return;
      }
      const lines = part.split("\n");
      lines.forEach((line, li) => {
        if (CMD_LINE_RE.test(line)) {
          container.append(makeCmdLine(line.trim()));
        } else {
          appendInlineRich(container, line);
          if (li < lines.length - 1) container.append(document.createTextNode("\n"));
        }
      });
    });
  }

  function msgTypeBadge(m) {
    const map = {
      proposal: ["ЗАЯВКА", "ok"],
      exec_result: ["ВЫПОЛНЕНО", "ok"],
      compaction: ["СЖАТИЕ", "warn"],
      diagnosis: ["ДИАГНОЗ", ""],
      triage: ["СИГНАЛ", ""],
      verdict: ["ВЕРДИКТ", "warn"],
    };
    if (m.sender === "overseer") return ["РЕВЬЮ", "ok"];
    return map[m.msg_type] || null;
  }

  function updateScrollBottomBtn() {
    const box = $("messages");
    const btn = $("scrollBottomBtn");
    if (!box || !btn) return;
    const distFromBottom = box.scrollHeight - box.scrollTop - box.clientHeight;
    if (distFromBottom > 140) {
      btn.hidden = false;
      btn.textContent = state.unseenCount > 0 ? `↓ Новые сообщения (${state.unseenCount})` : "↓ Вниз";
    } else {
      state.unseenCount = 0;
      btn.hidden = true;
    }
  }

  function renderMessages(opts = {}) {
    const box = $("messages");
    const list = state.messagesByChannel[state.currentChannel] || [];
    const isChannelSwitch = state.renderedChannel !== state.currentChannel;
    const forceBottom = Boolean(opts.forceBottom || isChannelSwitch);
    const prevScrollTop = box.scrollTop;
    const wasNearBottom = isChannelSwitch || (box.scrollHeight - box.scrollTop - box.clientHeight) < 95;
    const prevIds = isChannelSwitch ? new Set() : state.renderedMsgIds;

    const filtered = list.filter((m) => {
      if (state.importantOnly && !["proposal", "exec_result", "compaction", "verdict"].includes(m.msg_type) && m.sender !== "overseer") {
        return false;
      }
      if (state.filesOnly && !(m.content || "").includes("[ВЛОЖЕННЫЙ ФАЙЛ:")) {
        return false;
      }
      return true;
    });

    const div = el("div", "divider");
    div.append(
      el("span", "", `${state.currentChannel} / Показано ${filtered.length} из ${list.length}`),
      el("span", "", state.importantOnly ? "Фильтр: заявки и сжатия" : state.filesOnly ? "Фильтр: с файлами" : "Живой поток")
    );
    box.replaceChildren(div);

    if (!filtered.length) {
      box.append(el("p", "muted", "Сообщений пока нет."));
      state.renderedChannel = state.currentChannel;
      state.renderedMsgIds = new Set();
      state.unseenCount = 0;
      updateScrollBottomBtn();
      return;
    }

    const pinnedIds = new Set((uiPrefs.pins || []).map((p) => p.id));
    const nextIds = new Set();
    let addedNew = 0;

    filtered.forEach((m) => {
      const sid = String(m.id);
      nextIds.add(sid);
      const isNewMsg = !isChannelSwitch && !prevIds.has(sid);
      if (isNewMsg) addedNew += 1;

      const info = SENDER_META[m.sender] || { name: m.sender, icon: String(m.sender).slice(0, 2).toUpperCase(), role: "system" };
      const row = el("article", "message" + (isNewMsg ? " is-new" : ""));
      row.dataset.agent = m.sender;
      row.dataset.type = m.msg_type || "chat";
      row.dataset.msgId = String(m.id);

      const av = makeAgentAvatar(
        ["L1", "L2", "L3", "overseer"].includes(m.sender) ? m.sender : null,
        info.icon,
        { role: info.role }
      );

      const body = el("div", "msgbody");
      const meta = el("div", "meta");
      meta.append(el("strong", "", info.name));
      if (m.recipient && m.recipient !== "all" && m.recipient !== "group") {
        meta.append(el("span", "muted mono", `-> ${m.recipient}`));
      }
      meta.append(makeTimeEl(m.created_at));
      const b = msgTypeBadge(m);
      if (b) meta.append(el("span", `badge ${b[1]}`, b[0]));

      const bubble = el("div", "bubble");
      renderRichText(bubble, m.content || "");

      const actions = el("div", "msg-actions");
      const isPinned = pinnedIds.has(String(m.id));
      const pinBtn = el("button", "", isPinned ? "Открепить" : "Закрепить");
      pinBtn.type = "button";
      pinBtn.setAttribute("aria-pressed", String(isPinned));
      pinBtn.onclick = () => togglePin(m, info.name);

      const quoteBtn = el("button", "", "Ответить");
      quoteBtn.type = "button";
      quoteBtn.onclick = () => {
        $("draft").value = `> ${info.name}: "${(m.content || "").slice(0, 140).replace(/\n/g, " ")}"\n`;
        $("draft").focus();
      };

      const qaBtn = el("button", "", "На проверку");
      qaBtn.type = "button";
      qaBtn.onclick = async () => {
        await switchToChat("dm:overseer");
        $("draft").value = `Проверь сообщение от ${info.name} (${fmtDateTime(m.created_at)}):\n${(m.content || "").slice(0, 1200)}`;
        $("draft").focus();
      };

      const copyBtn = el("button", "", "Копировать");
      copyBtn.type = "button";
      copyBtn.onclick = () => {
        navigator.clipboard?.writeText(m.content || "");
        toast("Скопировано в буфер");
      };

      actions.append(pinBtn, quoteBtn, qaBtn, copyBtn);
      body.append(meta, bubble, actions);
      row.append(av, body);
      box.append(row);
    });

    state.renderedChannel = state.currentChannel;
    state.renderedMsgIds = nextIds;

    if (forceBottom) {
      box.scrollTop = box.scrollHeight;
      state.unseenCount = 0;
    } else if (wasNearBottom) {
      box.scrollTo({ top: box.scrollHeight, behavior: addedNew > 0 ? "smooth" : "auto" });
      state.unseenCount = 0;
    } else {
      box.scrollTop = prevScrollTop;
      if (addedNew > 0) state.unseenCount += addedNew;
    }
    updateScrollBottomBtn();
  }

  function togglePin(m, senderName) {
    uiPrefs.pins = uiPrefs.pins || [];
    const sid = String(m.id);
    const exists = uiPrefs.pins.some((p) => p.id === sid);
    if (exists) {
      uiPrefs.pins = uiPrefs.pins.filter((p) => p.id !== sid);
    } else {
      uiPrefs.pins.push({
        id: sid,
        channel: state.currentChannel,
        sender: senderName,
        snippet: (m.content || "").replace(/\s+/g, " ").slice(0, 56),
      });
    }
    savePrefs();
    renderMessages();
    renderRightRail();
  }

  // ---------- Attachments in Composer ----------
  function renderPendingFiles() {
    const box = $("pendingFiles");
    box.replaceChildren();
    state.pendingFiles.forEach((f, idx) => {
      const chip = el("div", "file-chip");
      const rm = el("button", "", "x");
      rm.type = "button";
      rm.onclick = () => {
        state.pendingFiles.splice(idx, 1);
        renderPendingFiles();
      };
      chip.append(el("span", "", f.name), el("small", "", fmtSize(f.size)), rm);
      box.append(chip);
    });
    box.hidden = !state.pendingFiles.length;
  }

  function addFiles(fileList) {
    const msgs = [];
    for (const file of fileList) {
      if (state.pendingFiles.length >= 5) {
        msgs.push("Максимум 5 файлов за сообщение.");
        break;
      }
      if (file.size > 256 * 1024) {
        msgs.push(`${file.name}: больше 256 КБ, обрежу при отправке.`);
      }
      if (!state.pendingFiles.some((x) => x.name === file.name && x.size === file.size)) {
        state.pendingFiles.push(file);
      }
    }
    $("attachmentStatus").textContent = msgs.join(" ");
    renderPendingFiles();
  }

  async function sendChatMessage(channel, rawText) {
    if (state.sending) return;
    let text = rawText.trim();
    if (state.pendingFiles.length) {
      const chunks = [];
      for (const f of state.pendingFiles) {
        try {
          const content = (await f.text()).slice(0, 1800);
          chunks.push(`[ВЛОЖЕННЫЙ ФАЙЛ: ${f.name} (${fmtSize(f.size)})]\n${content}`);
        } catch {
          chunks.push(`[ВЛОЖЕННЫЙ ФАЙЛ: ${f.name} (${fmtSize(f.size)}) - бинарный файл]`);
        }
      }
      text = [text, ...chunks].filter(Boolean).join("\n\n");
    }
    if (!text) return;

    if (channel === "group") {
      const target = $("targetSelect").value;
      if (target && target !== "all") {
        const prefix = target === "everyone" ? "@all" : `@${target}`;
        if (!text.toLowerCase().includes(prefix.toLowerCase())) {
          text = `${prefix} ${text}`;
        }
      }
    }

    state.sending = true;
    $("sendBtn").disabled = true;
    $("sendingHint").textContent = "ИИ обрабатывает запрос...";
    $("draft").value = "";
    state.pendingFiles = [];
    renderPendingFiles();
    $("attachmentStatus").textContent = "";

    try {
      await api("/api/chat", {
        method: "POST",
        body: JSON.stringify({ channel, text }),
      });
      await Promise.all([loadState(), loadChannelMessages(channel)]);
    } catch (e) {
      toast("Ошибка отправки: " + e.message);
    } finally {
      state.sending = false;
      $("sendBtn").disabled = false;
      $("sendingHint").textContent = "";
    }
  }

  // ---------- Workflow Views ----------
  async function openWorkflow(view) {
    state.currentView = view;
    $("chatPane").hidden = true;
    $("workflow").hidden = false;
    renderNav();
    if (view === "logs") {
      await loadLogs();
      renderLogsView();
    } else if (view === "ops") {
      await loadState();
      renderOpsView();
    } else if (view === "nodes") {
      await loadState();
      renderNodesView();
    } else if (view === "agents") {
      await loadState();
      renderAgentsView();
    }
  }

  async function loadLogs() {
    try {
      const data = await api("/api/logs?limit=300");
      state.logs = data.logs || [];
      renderTopBar();
    } catch (e) {
      toast("Ошибка загрузки логов: " + e.message);
    }
  }

  function renderLogsView() {
    const wf = $("workflow");
    const head = el("header");
    head.append(
      el("div", "eyebrow", "Black ICE · Телеметрия"),
      el("h1", "", "Журнал событий"),
      el("p", "muted", "Живые логи со всех узлов, WAF, honeypot, fail2ban, поддержки и системных служб. Клик по строке открывает детали и кнопку разбора через L3.")
    );

    const shell = el("section", "logs-shell");
    const controls = el("div", "logs-controls");

    const qInput = el("input");
    qInput.type = "search";
    qInput.placeholder = "Поиск: 503, fail2ban, waf, support, ssh...";
    qInput.value = state.logFilter.query;

    const lvlSel = el("select");
    [["all", "Все уровни"], ["CRITICAL", "CRITICAL"], ["ERROR", "ERROR"], ["WARN", "WARN"], ["INFO", "INFO"]].forEach(([v, t]) => lvlSel.append(new Option(t, v)));
    lvlSel.value = state.logFilter.level;

    const nodeNames = [...new Set(state.logs.map((l) => l.node_id))].sort();
    const nodeSel = el("select");
    nodeSel.append(new Option("Все узлы", "all"));
    nodeNames.forEach((n) => nodeSel.append(new Option(n, n)));
    nodeSel.value = state.logFilter.node;

    const svcNames = [...new Set(state.logs.map((l) => l.service))].sort();
    const svcSel = el("select");
    svcSel.append(new Option("Все сервисы", "all"));
    svcNames.forEach((s) => svcSel.append(new Option(s, s)));
    svcSel.value = state.logFilter.service;

    const ordSel = el("select");
    [["new", "Сначала новые"], ["old", "Сначала старые"], ["severity", "По важности"]].forEach(([v, t]) => ordSel.append(new Option(t, v)));
    ordSel.value = state.logFilter.order;

    const wrapField = (label, ctrl) => {
      const l = el("label", "", label);
      l.append(ctrl);
      return l;
    };
    controls.append(
      wrapField("Поиск", qInput),
      wrapField("Уровень", lvlSel),
      wrapField("Узел", nodeSel),
      wrapField("Сервис", svcSel),
      wrapField("Сортировка", ordSel)
    );

    const summary = el("div", "logs-summary");
    const countEl = el("span", "mono");
    const btnGroup = el("div", "pill-row");
    const refreshLogsBtn = el("button", "ghost", "Обновить");
    refreshLogsBtn.type = "button";
    refreshLogsBtn.onclick = async () => { await loadLogs(); renderLogsView(); };
    const resetBtn = el("button", "ghost", "Сбросить фильтры");
    resetBtn.type = "button";
    resetBtn.onclick = () => {
      state.logFilter = { query: "", level: "all", node: "all", service: "all", order: "new" };
      renderLogsView();
    };
    btnGroup.append(refreshLogsBtn, resetBtn);
    summary.append(countEl, btnGroup);

    const tableWrap = el("div", "logs-table-wrap");
    const table = el("table", "logs-table");
    const thead = el("thead");
    const tr = el("tr");
    ["Время", "Уровень", "Узел", "Сервис", "Событие"].forEach((h) => tr.append(el("th", "", h)));
    thead.append(tr);
    const tbody = el("tbody");
    table.append(thead, tbody);
    tableWrap.append(table);
    shell.append(controls, summary, tableWrap);
    wf.replaceChildren(head, shell);

    const sevRank = { CRITICAL: 4, ERROR: 3, WARN: 2, WARNING: 2, INFO: 1 };

    function updateTable() {
      state.logFilter = {
        query: qInput.value,
        level: lvlSel.value,
        node: nodeSel.value,
        service: svcSel.value,
        order: ordSel.value,
      };
      const q = qInput.value.trim().toLowerCase();
      const filtered = state.logs.filter((l) => {
        const lvl = (l.level || "INFO").toUpperCase();
        if (lvlSel.value !== "all" && lvl !== lvlSel.value && !(lvlSel.value === "WARN" && lvl === "WARNING")) return false;
        if (nodeSel.value !== "all" && l.node_id !== nodeSel.value) return false;
        if (svcSel.value !== "all" && l.service !== svcSel.value) return false;
        if (q && ![l.node_id, l.service, l.raw_line, l.redacted_line].join(" ").toLowerCase().includes(q)) return false;
        return true;
      });
      filtered.sort((a, b) => {
        if (ordSel.value === "severity") return (sevRank[b.level] || 0) - (sevRank[a.level] || 0) || b.id - a.id;
        return ordSel.value === "old" ? a.id - b.id : b.id - a.id;
      });

      countEl.textContent = `Показано ${filtered.length} из ${state.logs.length}`;
      tbody.replaceChildren();

      if (!filtered.length) {
        const r = el("tr");
        const c = el("td", "muted", "События по этим фильтрам не найдены.");
        c.colSpan = 5;
        r.append(c);
        tbody.append(r);
        return;
      }

      filtered.slice(0, 180).forEach((l) => {
        const row = el("tr");
        const lvlTd = el("td");
        const lvlBadge = el("span", "log-level", l.level || "INFO");
        lvlBadge.dataset.level = (l.level || "INFO").toUpperCase();
        lvlTd.append(lvlBadge);

        const evTd = el("td");
        const evBtn = el("button", "event-name", (l.raw_line || l.redacted_line || "").slice(0, 140));
        evBtn.type = "button";
        evBtn.onclick = () => showLogDetailModal(l);
        evTd.append(evBtn);

        row.append(
          el("td", "mono", fmtTime(l.created_at)),
          lvlTd,
          el("td", "mono", l.node_id),
          el("td", "mono", l.service),
          evTd
        );
        tbody.append(row);
      });
    }

    qInput.oninput = updateTable;
    lvlSel.onchange = updateTable;
    nodeSel.onchange = updateTable;
    svcSel.onchange = updateTable;
    ordSel.onchange = updateTable;
    updateTable();
  }

  function showLogDetailModal(log) {
    const dl = el("dl", "event-detail");
    [
      ["ID", log.id],
      ["Время", fmtDateTime(log.created_at)],
      ["Узел", log.node_id],
      ["Сервис", log.service],
      ["Уровень", log.level],
      ["Исходная строка", log.raw_line || "-"],
      ["Для L1/L2 (Redacted)", log.redacted_line || "-"],
    ].forEach(([k, v]) => dl.append(el("dt", "", k), el("dd", "mono", v)));

    const bar = el("div", "pill-row");
    const askL3 = el("button", "primary", "Передать L3 на разбор");
    askL3.type = "button";
    askL3.onclick = async () => {
      $("dialog").close();
      await switchToChat("dm:L3");
      $("draft").value = `Разбери событие из логов (${log.node_id}/${log.service}, ${fmtDateTime(log.created_at)}, ${log.level}):\n${log.raw_line}`;
      $("draft").focus();
    };
    const copyBtn = el("button", "ghost", "Копировать строку");
    copyBtn.type = "button";
    copyBtn.onclick = () => { navigator.clipboard?.writeText(log.raw_line || ""); toast("Скопировано"); };
    bar.append(askL3, copyBtn);
    openModal(`Событие #${log.id} · ${log.node_id}/${log.service}`, dl, bar);
  }

  function renderOpsView() {
    const wf = $("workflow");
    const head = el("header");
    head.append(
      el("div", "eyebrow", "Black ICE · Контроль и аудит"),
      el("h1", "", "Действия ИИ и Заявки L3"),
      el("p", "muted", "Полноширинная лента действий ИИ с подсветкой команд, заявки L3 на выполнение и уведомления Telegram.")
    );

    const pendingProps = state.proposals.filter((p) => ["pending", "revised"].includes(p.status));

    // Top sub-tabs
    const tabs = el("div", "ops-tabs");
    [
      ["activity", "Деятельность ИИ", state.activity.length],
      ["proposals", "Заявки L3", state.proposals.length],
      ["tg", "Telegram", state.tg_outbox.length],
    ].forEach(([id, label, cnt]) => {
      const b = el("button", "ops-tab" + (state.opsTab === id ? " is-active" : ""));
      b.type = "button";
      b.append(el("span", "", label), el("span", "count-pill", String(cnt)));
      b.onclick = () => { state.opsTab = id; renderOpsView(); };
      tabs.append(b);
    });

    const bodyNodes = [head, tabs];

    if (state.opsTab !== "proposals" && pendingProps.length) {
      const banner = el("div", "ops-pending-banner");
      banner.append(el("span", "", `Ожидают решения заявки L3: ${pendingProps.length} (${pendingProps.map((p) => p.id).slice(0, 3).join(", ")})`));
      const goBtn = el("button", "ghost", "Открыть заявки");
      goBtn.type = "button";
      goBtn.onclick = () => { state.opsTab = "proposals"; renderOpsView(); };
      banner.append(goBtn);
      bodyNodes.push(banner);
    }

    if (state.opsTab === "activity") {
      const toolbar = el("div", "ops-toolbar");
      [["all", "Все"], ["L1", "L1"], ["L2", "L2"], ["L3", "L3"], ["overseer", "Присмотрщик"]].forEach(([id, label]) => {
        const b = el("button", "pill-btn" + (state.activityFilter === id ? " is-active" : ""));
        b.type = "button";
        if (id !== "all") {
          b.append(makeAgentAvatar(id, id, { size: "sm", showTag: false, role: id }));
        }
        b.append(el("span", "", label));
        b.onclick = () => { state.activityFilter = id; renderOpsView(); };
        toolbar.append(b);
      });

      const typeSel = el("select", "ops-type-sel");
      [
        ["all", "Все типы"],
        ["read_tool", "Инспекции"],
        ["proposal", "Заявки"],
        ["exec", "Выполнение"],
        ["verdict", "Вердикты"],
        ["chat", "Чат"],
        ["audit_silent", "Тихий аудит"],
        ["compaction", "Сжатие"],
      ].forEach(([v, t]) => typeSel.append(new Option(t, v)));
      typeSel.value = state.opsTypeFilter;

      const qIn = el("input", "ops-search");
      qIn.type = "search";
      qIn.placeholder = "Фильтр по команде, узлу, тексту...";
      qIn.value = state.opsQuery;

      toolbar.append(typeSel, qIn);
      bodyNodes.push(toolbar);

      const listEl = el("div", "act-feed");
      listEl.id = "activity-list";

      function fillActivity() {
        state.opsTypeFilter = typeSel.value;
        state.opsQuery = qIn.value;
        const q = qIn.value.trim().toLowerCase();
        const items = state.activity.filter((a) => {
          if (state.activityFilter !== "all" && a.agent_id !== state.activityFilter) return false;
          if (state.opsTypeFilter !== "all" && a.action_type !== state.opsTypeFilter) return false;
          if (q) {
            const blob = `${a.agent_id} ${a.title} ${a.node_id || ""} ${a.action_type || ""} ${a.detail || ""} ${(a.commands || []).join(" ")}`.toLowerCase();
            if (!blob.includes(q)) return false;
          }
          return true;
        });

        listEl.replaceChildren();
        if (!items.length) {
          listEl.append(el("p", "muted", "Активности по выбранному фильтру пока нет."));
          return;
        }

        items.slice(0, 100).forEach((a) => {
          const info = SENDER_META[a.agent_id] || { name: a.agent_id, icon: String(a.agent_id || "?").slice(0, 2), role: "system" };
          const row = el("article", "act-row");
          const av = makeAgentAvatar(
            ["L1", "L2", "L3", "overseer"].includes(a.agent_id) ? a.agent_id : null,
            info.icon,
            { size: "md", showTag: true, role: info.role }
          );

          const body = el("div", "act-body");
          const hd = el("div", "act-row-head");
          hd.append(el("strong", "", info.name), el("span", "", a.title || ""));
          if (a.node_id) hd.append(el("span", "badge", a.node_id));
          if (a.action_type) {
            const tCls = a.action_type === "exec" || a.action_type === "audit_silent" ? "ok" : a.action_type === "verdict" || a.action_type === "proposal" ? "warn" : "";
            hd.append(el("span", `badge ${tCls}`, a.action_type));
          }
          hd.append(makeTimeEl(a.created_at));
          body.append(hd);

          if (Array.isArray(a.commands) && a.commands.length) {
            a.commands.forEach((cmd) => {
              const s = String(cmd || "").trim();
              if (s) body.append(makeCmdLine(s));
            });
          }

          if (a.detail) {
            const det = el("div", "act-detail");
            const isLong = a.detail.length > 280 || (a.detail.match(/\n/g) || []).length > 4;
            if (isLong) det.classList.add("is-clamped");
            renderRichText(det, a.detail);
            body.append(det);
            if (isLong) {
              const tog = el("button", "act-toggle", "Развернуть");
              tog.type = "button";
              tog.onclick = () => {
                const clamped = det.classList.toggle("is-clamped");
                tog.textContent = clamped ? "Развернуть" : "Свернуть";
              };
              body.append(tog);
            }
          }

          row.append(av, body);
          listEl.append(row);
        });
      }

      typeSel.onchange = fillActivity;
      qIn.oninput = fillActivity;
      fillActivity();
      bodyNodes.push(listEl);
    } else if (state.opsTab === "proposals") {
      if (!state.proposals.length) {
        bodyNodes.push(el("p", "muted", "Заявок пока нет."));
      } else {
        const pGrid = el("div", "prop-grid");
        state.proposals.forEach((p) => {
          const box = el("section", "card");
          const top = el("div", "activity-item-head");
          const left = el("span", "provider-inline");
          left.append(
            makeAgentAvatar("L3", "L3", { size: "sm", showTag: false, role: "L3" }),
            el("strong", "mono", `${p.id} · ${p.host || "hostvds-eu"}`)
          );
          const stCls = p.status === "executed" ? "ok" : p.status === "vetoed" || p.status === "exec_failed" ? "danger" : "warn";
          top.append(left, el("span", `badge ${stCls}`, `${p.status}${p.overseer_verdict ? " / " + p.overseer_verdict : ""}`));
          box.append(top);
          if (p.reason) box.append(el("p", "", p.reason));
          const cmds = Array.isArray(p.commands) ? p.commands : [];
          cmds.forEach((c) => box.append(makeCmdLine(String(c))));
          if (p.overseer_comment) {
            const ovRow = el("div", "provider-inline");
            ovRow.style.margin = "8px 0 4px";
            ovRow.append(
              makeAgentAvatar("overseer", "QA", { size: "sm", showTag: false, role: "overseer" }),
              el("span", "muted", p.overseer_comment)
            );
            box.append(ovRow);
          }
          if (p.exec_output) {
            const outBox = el("div", "code-box");
            renderRichText(outBox, p.exec_output);
            box.append(outBox);
          }
          if (["pending", "revised", "vetoed"].includes(p.status)) {
            const approveBtn = el("button", "primary", "Одобрить и выполнить (Owner)");
            approveBtn.type = "button";
            approveBtn.onclick = async () => {
              if (!confirm(`Выполнить заявку ${p.id} на ${p.host} с правами владельца?`)) return;
              approveBtn.disabled = true;
              try {
                await api(`/api/proposals/${encodeURIComponent(p.id)}/approve`, { method: "POST" });
                toast(`Заявка ${p.id} выполнена`);
                await loadState();
                renderOpsView();
              } catch (e) {
                toast("Ошибка выполнения: " + e.message);
                approveBtn.disabled = false;
              }
            };
            box.append(approveBtn);
          }
          pGrid.append(box);
        });
        bodyNodes.push(pGrid);
      }
    } else {
      const tgList = el("div", "act-feed");
      if (!state.tg_outbox.length) {
        tgList.append(el("p", "muted", "Исходящих уведомлений Telegram пока нет."));
      } else {
        state.tg_outbox.slice(0, 40).forEach((t) => {
          const row = el("article", "act-row");
          const av = makeAgentAvatar(
            ["L1", "L2", "L3", "overseer"].includes(t.sender) ? t.sender : null,
            String(t.sender || "TG").slice(0, 2).toUpperCase(),
            { size: "md", showTag: false, role: t.sender || "system" }
          );
          const body = el("div", "act-body");
          const hd = el("div", "act-row-head");
          hd.append(el("strong", "mono", `${t.kind} · ${t.sender}`), makeTimeEl(t.created_at));
          const det = el("div", "act-detail");
          renderRichText(det, t.message || "");
          body.append(hd, det);
          row.append(av, body);
          tgList.append(row);
        });
      }
      bodyNodes.push(tgList);
    }

    wf.replaceChildren(...bodyNodes);
  }

  function renderNodesView() {
    const wf = $("workflow");
    const head = el("header");
    head.append(
      el("div", "eyebrow", "Black ICE · Инфраструктура"),
      el("h1", "", "Узлы и Сервисы"),
      el("p", "muted", "Состояние серверов, нагрузка CPU/RAM/Disk, активные службы и быстрая диагностика через L3.")
    );

    const grid = el("div", "cards-grid");
    state.nodes.forEach((n) => {
      const c = el("section", "card");
      const hd = el("h2");
      hd.append(
        el("span", "", n.name || n.node_id),
        el("span", `badge ${n.status === "online" ? "ok" : "warn"}`, n.status)
      );
      c.append(hd, el("p", "mono", `${n.node_id} · ${n.host} · ${n.role}`));

      const m = n.metrics || {};
      const mLine = [
        m.load1 !== undefined ? `load: ${m.load1}` : null,
        m.mem_pct !== undefined ? `RAM: ${m.mem_pct}%` : null,
        m.disk_pct !== undefined ? `Disk: ${m.disk_pct}%` : null,
        m.total_users !== undefined ? `Users: ${m.total_users}` : null,
        m.nodes_online !== undefined ? `Nodes: ${m.nodes_online}` : null,
      ].filter(Boolean).join(" · ");
      if (mLine) c.append(el("p", "mono", mLine));

      const svcs = n.services || {};
      const sWrap = el("div", "pill-row");
      Object.entries(svcs).forEach(([sname, sst]) => {
        const ok = ["active", "online", "ok", "200"].includes(String(sst).toLowerCase());
        const chip = el("span", `svc-chip ${ok ? "ok" : "bad"}`, `${sname}: ${sst}`);
        sWrap.append(chip);
      });
      c.append(sWrap);

      const bar = el("div", "pill-row");
      const logsBtn = el("button", "ghost", "Логи узла");
      logsBtn.type = "button";
      logsBtn.onclick = () => {
        state.logFilter.node = n.node_id;
        openWorkflow("logs");
      };
      const checkBtn = el("button", "primary", "Проверить через L3");
      checkBtn.type = "button";
      checkBtn.onclick = async () => {
        await switchToChat("dm:L3");
        $("draft").value = `Проверь состояние узла ${n.node_id} (${n.host}): сервисы, ошибки в логах и нагрузку. Без изменений, только диагностика.`;
        $("draft").focus();
      };
      bar.append(logsBtn, checkBtn);
      if (n.node_id !== "local-server") {
        const delBtn = el("button", "danger-btn", "Удалить");
        delBtn.type = "button";
        delBtn.onclick = async () => {
          if (!confirm(`Удалить узел ${n.node_id}?`)) return;
          try {
            await api(`/api/nodes/${encodeURIComponent(n.node_id)}`, { method: "DELETE" });
            toast(`Узел ${n.node_id} удалён`);
            await loadState();
            renderNodesView();
          } catch (e) { toast("Ошибка: " + e.message); }
        };
        bar.append(delBtn);
      }
      c.append(bar);
      grid.append(c);
    });

    // Agent connection & node creation card
    const connectCard = el("section", "card");
    connectCard.style.marginTop = "16px";
    connectCard.append(
      el("h2", "", "Подключить новый сервер / агент логов"),
      el("p", "muted", "Универсальный агент (agent/black_ice_agent.py) работает на чистом Python 3 без зависимостей и отправляет логи/метрики на POST /api/v1/ingest.")
    );
    const originUrl = window.location.origin;
    const sampleCmd = `python3 black_ice_agent.py --server ${originUrl} --token YOUR_INGEST_TOKEN --node web-01 --log nginx:/var/log/nginx/error.log --service nginx`;
    const sampleCurl = `curl -X POST ${originUrl}/api/v1/ingest -H "Content-Type: application/json" -H "X-Ingest-Token: YOUR_INGEST_TOKEN" -d '{"node_id":"web-01","items":[{"service":"app","level":"ERROR","line":"Database timeout"}]}'`;
    connectCard.append(makeCmdLine(sampleCmd), makeCmdLine(sampleCurl));

    const addRow = el("div", "logs-controls");
    addRow.style.padding = "8px 0 0";
    const idIn = el("input"); idIn.placeholder = "ID узла (например: web-01)";
    const nameIn = el("input"); nameIn.placeholder = "Название (Web Server 01)";
    const hostIn = el("input"); hostIn.placeholder = "IP или домен (10.0.0.5)";
    const sshUserIn = el("input"); sshUserIn.placeholder = "SSH user (опционально, root)";
    const sshKeyIn = el("input"); sshKeyIn.placeholder = "Путь к SSH-ключу (опционально)";
    addRow.append(idIn, nameIn, hostIn, sshUserIn, sshKeyIn);

    const addBtn = el("button", "primary", "Добавить узел");
    addBtn.type = "button";
    addBtn.onclick = async () => {
      if (!idIn.value.trim() || !hostIn.value.trim()) {
        toast("Укажи ID узла и хост");
        return;
      }
      try {
        await api("/api/nodes", {
          method: "POST",
          body: JSON.stringify({
            id: idIn.value.trim(),
            name: nameIn.value.trim() || idIn.value.trim(),
            host: hostIn.value.trim(),
            ssh_user: sshUserIn.value.trim() || "root",
            ssh_key: sshKeyIn.value.trim(),
          }),
        });
        toast(`Узел ${idIn.value.trim()} добавлен`);
        await loadState();
        renderNodesView();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    connectCard.append(addRow, addBtn);

    wf.replaceChildren(head, grid, connectCard);
  }

  function renderAgentsView() {
    const wf = $("workflow");
    const head = el("header");
    head.append(
      el("div", "eyebrow", "Black ICE · Настройка ИИ"),
      el("h1", "", "Агенты, Контекст и Промпты"),
      el("p", "muted", "Управление лимитами памяти, ручное сжатие контекста, редактирование системных задач и настройки Telegram.")
    );

    const agentsGrid = el("div", "cards-grid");
    state.agents.forEach((ag) => {
      const c = el("section", "card");
      const pct = Math.min(100, Math.round((ag.context_tokens / Math.max(ag.context_limit, 1)) * 100));
      const hd = el("h2");
      const titleWrap = el("span", "provider-inline");
      titleWrap.append(
        makeAgentAvatar(ag.agent_id, ag.agent_id, { size: "md", showTag: false, role: ag.agent_id }),
        makeStatusLamp(ag),
        el("span", "", `${ag.agent_id} · ${ag.title}`)
      );
      hd.append(titleWrap, el("span", "badge" + (isAgentBusy(ag) ? " ok" : ""), isAgentBusy(ag) ? "работает" : "ожидает"));
      c.append(
        hd,
        el("p", "mono", ag.model),
        el("p", "mono muted", `Контекст: ${ag.context_tokens.toLocaleString("ru")} / ${ag.context_limit.toLocaleString("ru")} (${pct}%)`)
      );

      const modelIn = el("input");
      modelIn.className = "mono";
      modelIn.value = ag.model || "";
      modelIn.placeholder = "provider/model-name";
      const modelLbl = el("label", "", "Модель OpenRouter");
      modelLbl.append(modelIn);

      const limInput = el("input");
      limInput.type = "number";
      limInput.min = "5000";
      limInput.max = "1000000";
      limInput.step = "1000";
      limInput.value = String(ag.context_limit);
      const limLbl = el("label", "", "Лимит контекста (токены)");
      limLbl.append(limInput);
      c.append(modelLbl, limLbl);

      const bar = el("div", "pill-row");
      const saveLim = el("button", "ghost", "Сохранить");
      saveLim.type = "button";
      saveLim.onclick = async () => {
        try {
          if (modelIn.value.trim() && modelIn.value.trim() !== ag.model) {
            await api(`/api/agents/${ag.agent_id}/model`, {
              method: "POST",
              body: JSON.stringify({ model: modelIn.value.trim() }),
            });
          }
          await api(`/api/agents/${ag.agent_id}/limit`, {
            method: "POST",
            body: JSON.stringify({ context_limit: Number(limInput.value) }),
          });
          toast(`Настройки ${ag.agent_id} обновлены`);
          await loadState();
          renderAgentsView();
        } catch (e) { toast("Ошибка: " + e.message); }
      };

      const compBtn = el("button", "primary", "Сжать память");
      compBtn.type = "button";
      compBtn.onclick = async () => {
        try {
          await api(`/api/agents/${ag.agent_id}/compact`, { method: "POST" });
          toast(`Память ${ag.agent_id} сжата`);
          await loadState();
          renderAgentsView();
        } catch (e) { toast("Ошибка: " + e.message); }
      };

      bar.append(saveLim, compBtn);
      c.append(bar);
      agentsGrid.append(c);
    });

    // Prompts Editor
    const promptCard = el("section", "card");
    promptCard.style.marginTop = "16px";
    promptCard.append(el("h2", "", "Системные промпты"));
    const pSel = el("select");
    [["l1", "L1 Сканер"], ["l2", "L2 Тактик"], ["l3", "L3 Стратег"], ["overseer", "Присмотрщик"], ["compaction", "Сжатие памяти"]].forEach(([v, t]) => pSel.append(new Option(t, v)));
    const pText = el("textarea");
    pText.rows = 12;
    pText.className = "mono";
    pText.value = state.prompts[pSel.value] || "";
    pSel.onchange = () => { pText.value = state.prompts[pSel.value] || ""; };

    const savePromptBtn = el("button", "primary", "Сохранить промпт");
    savePromptBtn.type = "button";
    savePromptBtn.onclick = async () => {
      try {
        await api(`/api/prompts/${pSel.value}`, {
          method: "POST",
          body: JSON.stringify({ content: pText.value }),
        });
        state.prompts[pSel.value] = pText.value;
        toast(`Промпт ${pSel.value} сохранён`);
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    promptCard.append(pSel, pText, savePromptBtn);

    // Telegram Config
    const tgCard = el("section", "card");
    tgCard.append(
      el("h2", "", `Telegram-уведомления (${state.tg_configured ? "подключён" : "не настроен"})`),
      el("p", "muted", "Только отчёты L3, тревоги Присмотрщика и лимит бюджета (без ежедневных сводок).")
    );
    const tokIn = el("input");
    tokIn.type = "password";
    tokIn.placeholder = "Новый BOT_TOKEN (оставь пустым, чтобы не менять)";
    const chatIn = el("input");
    chatIn.placeholder = "Admin Chat ID";
    const saveTg = el("button", "ghost", "Сохранить Telegram");
    saveTg.type = "button";
    saveTg.onclick = async () => {
      try {
        await api("/api/settings/telegram", {
          method: "POST",
          body: JSON.stringify({ bot_token: tokIn.value, admin_chat_id: chatIn.value }),
        });
        tokIn.value = "";
        toast("Настройки Telegram сохранены");
        await loadState();
        renderAgentsView();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    const delTg = el("button", "danger-btn", "Удалить Telegram");
    delTg.type = "button";
    delTg.disabled = !state.tg_configured;
    delTg.onclick = async () => {
      if (!confirm("Удалить сохранённые настройки Telegram?")) return;
      try {
        await api("/api/settings/telegram", { method: "DELETE" });
        toast("Настройки Telegram удалены");
        await loadState();
        renderAgentsView();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    const tgBtns = el("div", "pill-row");
    tgBtns.append(saveTg, delTg);
    tgCard.append(tokIn, chatIn, tgBtns);

    wf.replaceChildren(head, agentsGrid, promptCard, tgCard);
  }

  // ---------- Global Search (Ctrl+K) ----------
  function openSearchModal() {
    const input = el("input");
    input.placeholder = "Поиск по чатам, заявкам и логам (например: 503, waf, nginx, VETO)";
    const results = el("div");

    function runSearch() {
      results.replaceChildren();
      const q = input.value.trim().toLowerCase();
      if (!q) {
        results.append(el("p", "muted", "Введи слово для поиска по чатам, логам и заявкам."));
        return;
      }

      // 1. Chats
      Object.entries(state.messagesByChannel).forEach(([ch, list]) => {
        list.forEach((m) => {
          if (!(m.content || "").toLowerCase().includes(q)) return;
          const btn = el("button", "ghost hit", `[Чат ${ch}] ${m.sender}: ${(m.content || "").slice(0, 110)}`);
          btn.type = "button";
          btn.onclick = async () => {
            $("dialog").close();
            await switchToChat(ch);
            const node = $("messages").querySelector(`[data-msg-id="${m.id}"]`);
            node?.scrollIntoView({ block: "center" });
            node?.animate([{ background: "var(--raised)" }, { background: "transparent" }], 1400);
          };
          results.append(btn);
        });
      });

      // 2. Proposals
      state.proposals.forEach((p) => {
        const blob = `${p.id} ${p.host} ${p.reason} ${(p.commands || []).join(" ")} ${p.overseer_comment || ""}`.toLowerCase();
        if (!blob.includes(q)) return;
        const btn = el("button", "ghost hit", `[Заявка ${p.id} · ${p.status}] ${(p.reason || "").slice(0, 100)}`);
        btn.type = "button";
        btn.onclick = () => { $("dialog").close(); openWorkflow("ops"); };
        results.append(btn);
      });

      // 3. Logs
      state.logs.slice(0, 200).forEach((l) => {
        if (!`${l.node_id} ${l.service} ${l.raw_line}`.toLowerCase().includes(q)) return;
        const btn = el("button", "ghost hit", `[Лог ${l.node_id}/${l.service}] ${(l.raw_line || "").slice(0, 100)}`);
        btn.type = "button";
        btn.onclick = () => showLogDetailModal(l);
        results.append(btn);
      });

      if (!results.childElementCount) {
        results.append(el("p", "muted", "Совпадений не найдено."));
      }
    }

    input.oninput = runSearch;
    openModal("Глобальный поиск · Black ICE", input, results);
    input.focus();
  }

  // ---------- Export Helpers ----------
  function downloadText(filename, text) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  // ---------- Live State & WebSocket ----------
  async function loadState() {
    const data = await api("/api/state");
    Object.assign(state, {
      mode: data.mode,
      openrouter_enabled: data.openrouter_enabled,
      agents: data.agents || [],
      budget: data.budget || state.budget,
      nodes: data.nodes || [],
      proposals: data.proposals || [],
      activity: data.activity || [],
      tg_outbox: data.tg_outbox || [],
      prompts: data.prompts || {},
      tg_configured: Boolean(data.tg_configured),
      secrets: data.secrets || state.secrets,
    });
    renderTopBar();
    renderNav();
    renderRightRail();
  }

  function connectWS() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onopen = () => {
      state.wsOnline = true;
      renderTopBar();
    };
    ws.onclose = () => {
      state.wsOnline = false;
      renderTopBar();
      setTimeout(connectWS, 3000);
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        handleWsEvent(msg);
      } catch {}
    };
  }

  function handleWsEvent(ev) {
    if (ev.type === "message" && ev.message) {
      const ch = ev.message.channel || "group";
      const arr = state.messagesByChannel[ch] || [];
      if (!arr.some((x) => x.id === ev.message.id)) {
        arr.push(ev.message);
        state.messagesByChannel[ch] = arr;
      }
      if (state.currentView === "chat" && state.currentChannel === ch) renderMessages();
    } else if (ev.type === "agents" && ev.agents) {
      state.agents = ev.agents;
      renderNav();
      renderRightRail();
      if (state.currentView === "agents") renderAgentsView();
    } else if (ev.type === "budget" && ev.budget) {
      state.budget = ev.budget;
      renderTopBar();
      renderRightRail();
    } else if (ev.type === "nodes" && ev.nodes) {
      state.nodes = ev.nodes;
      renderTopBar();
      if (state.currentView === "nodes") renderNodesView();
    } else if (ev.type === "proposal" && ev.proposal) {
      const idx = state.proposals.findIndex((p) => p.id === ev.proposal.id);
      if (idx >= 0) state.proposals[idx] = ev.proposal;
      else state.proposals.unshift(ev.proposal);
      renderTopBar();
      if (state.currentView === "ops") renderOpsView();
    } else if (ev.type === "activity" && ev.item) {
      state.activity.unshift(ev.item);
      state.activity = state.activity.slice(0, 120);
      if (state.currentView === "ops") renderOpsView();
    } else if (ev.type === "mode" && ev.mode) {
      state.mode = ev.mode;
      renderTopBar();
      renderRightRail();
    } else if (ev.type === "toast" && ev.text) {
      toast(ev.text);
    } else if (ev.type === "logs_ingested") {
      if (state.currentView === "logs") loadLogs().then(renderLogsView);
    }
  }

  // ---------- Settings, Write-only API Keys & Tools Modal ----------
  function openSettingsModal() {
    const sec = state.secrets || {};

    // 1. OpenRouter API Key (write-only, never returned in plaintext)
    const orGrp = el("div", "settings-group");
    orGrp.append(
      el("h3", "", `OpenRouter API Key · ${sec.openrouter_configured ? `настроен (${sec.openrouter_mask})` : "не задан"}`),
      el("p", "muted", "Ключ сохраняется один раз на сервере и больше никогда не возвращается в браузер. Можно заменить новым или удалить.")
    );
    const orIn = el("input");
    orIn.type = "password";
    orIn.autocomplete = "new-password";
    orIn.placeholder = "sk-or-v1-... (вставь новый ключ)";
    const orRow = el("div", "settings-actions");
    const orSave = el("button", "primary", "Сохранить ключ");
    orSave.type = "button";
    orSave.onclick = async () => {
      if (!orIn.value.trim()) return toast("Введи ключ OpenRouter");
      try {
        await api("/api/settings/openrouter", { method: "POST", body: JSON.stringify({ api_key: orIn.value.trim() }) });
        orIn.value = "";
        toast("OpenRouter ключ сохранён (скрыт для безопасности)");
        await loadState();
        openSettingsModal();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    const orDel = el("button", "danger-btn", "Удалить ключ");
    orDel.type = "button";
    orDel.disabled = !sec.openrouter_configured;
    orDel.onclick = async () => {
      if (!confirm("Удалить сохранённый OpenRouter API-ключ?")) return;
      try {
        await api("/api/settings/openrouter", { method: "DELETE" });
        toast("OpenRouter ключ удалён");
        await loadState();
        openSettingsModal();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    orRow.append(orSave, orDel);
    orGrp.append(orIn, orRow);

    // 2. External Log Agent Ingest Token (shown once on rotation)
    const ingGrp = el("div", "settings-group");
    ingGrp.append(
      el("h3", "", `Ingest Token для агентов · ${sec.ingest_configured ? `активен (${sec.ingest_mask})` : "отключён"}`),
      el("p", "muted", "Передаётся агентами в заголовке X-Ingest-Token на POST /api/v1/ingest. При генерации показывается ровно один раз.")
    );
    const onceBox = el("div");
    const ingRow = el("div", "settings-actions");
    const ingGen = el("button", "ghost", "Сгенерировать новый токен");
    ingGen.type = "button";
    ingGen.onclick = async () => {
      if (sec.ingest_configured && !confirm("Сгенерировать новый Ingest Token? Старый перестанет работать.")) return;
      try {
        const res = await api("/api/settings/ingest-token", { method: "POST", body: JSON.stringify({ token: "" }) });
        onceBox.replaceChildren(
          el("p", "muted", "Скопируй токен сейчас — после закрытия окна он больше не отобразится:"),
          makeCmdLine(res.token_once || "")
        );
        await loadState();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    const ingDel = el("button", "danger-btn", "Удалить токен");
    ingDel.type = "button";
    ingDel.disabled = !sec.ingest_configured;
    ingDel.onclick = async () => {
      if (!confirm("Удалить Ingest Token? Внешние агенты не смогут слать логи до создания нового.")) return;
      try {
        await api("/api/settings/ingest-token", { method: "DELETE" });
        toast("Ingest Token удалён");
        await loadState();
        openSettingsModal();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    ingRow.append(ingGen, ingDel);
    ingGrp.append(ingRow, onceBox);

    // 3. Daily Budget
    const budGrp = el("div", "settings-group");
    budGrp.append(el("h3", "", "Дневной лимит OpenRouter (USD)"));
    const budIn = el("input");
    budIn.type = "number";
    budIn.min = "0.1";
    budIn.max = "500";
    budIn.step = "0.5";
    budIn.value = String(sec.daily_budget_usd || state.budget.limit_usd || 2.0);
    const budSave = el("button", "ghost", "Сохранить бюджет");
    budSave.type = "button";
    budSave.onclick = async () => {
      try {
        await api("/api/settings/budget", { method: "POST", body: JSON.stringify({ daily_budget_usd: Number(budIn.value) }) });
        toast("Дневной бюджет обновлён");
        await loadState();
      } catch (e) { toast("Ошибка: " + e.message); }
    };
    budGrp.append(budIn, budSave);

    // 4. Theme & Sidebars
    const themeGrp = el("div", "settings-group");
    themeGrp.append(el("h3", "", "Оформление и панели"));
    const sel = el("select", "settings-select");
    [
      ["arctic", "Arctic Dark"],
      ["arctic-light", "Arctic Light"],
      ["nightrun", "Nightrun"],
      ["dispatch", "Dispatch"],
      ["afterhours", "Afterhours"],
    ].forEach(([v, t]) => sel.append(new Option(t, v)));
    sel.value = uiPrefs.theme || "arctic";
    sel.onchange = () => applyTheme(sel.value);
    const pRow = el("div", "settings-actions");
    pRow.style.marginTop = "8px";
    const lBtn = el("button", "ghost", uiPrefs.hideLeft ? "Показать левую панель" : "Скрыть левую панель");
    lBtn.type = "button";
    lBtn.onclick = () => {
      uiPrefs.hideLeft = !uiPrefs.hideLeft;
      savePrefs();
      applySidebars();
      lBtn.textContent = uiPrefs.hideLeft ? "Показать левую панель" : "Скрыть левую панель";
    };
    const rBtn = el("button", "ghost", uiPrefs.hideRight ? "Показать правую панель" : "Скрыть правую панель");
    rBtn.type = "button";
    rBtn.onclick = () => {
      uiPrefs.hideRight = !uiPrefs.hideRight;
      savePrefs();
      applySidebars();
      rBtn.textContent = uiPrefs.hideRight ? "Показать правую панель" : "Скрыть правую панель";
    };
    pRow.append(lBtn, rBtn);
    themeGrp.append(sel, pRow);

    // 5. Tools
    const toolsGrp = el("div", "settings-group");
    toolsGrp.append(el("h3", "", "Инструменты"));
    const tRow = el("div", "settings-actions");
    const refBtn = el("button", "ghost", "Обновить данные");
    refBtn.type = "button";
    refBtn.onclick = async () => {
      $("dialog").close();
      await Promise.all([loadState(), loadLogs()]);
      if (state.currentView === "chat") await loadChannelMessages(state.currentChannel);
      else openWorkflow(state.currentView);
      toast("Данные обновлены");
    };
    const expChat = el("button", "ghost", "Экспорт переписки");
    expChat.type = "button";
    expChat.onclick = () => {
      const list = state.messagesByChannel[state.currentChannel] || [];
      const txt = list.map((m) => `${fmtDateTime(m.created_at)} · ${m.sender}\n${m.content}`).join("\n\n");
      downloadText(`black-ice-${state.currentChannel.replace(":", "-")}.txt`, txt || "Пусто");
      toast("Переписка выгружена");
    };
    const expLogs = el("button", "ghost", "Экспорт логов");
    expLogs.type = "button";
    expLogs.onclick = async () => {
      if (!state.logs.length) await loadLogs();
      const txt = state.logs.map((l) => `[${fmtDateTime(l.created_at)}] ${l.node_id}/${l.service} [${l.level}] ${l.raw_line}`).join("\n");
      downloadText("black-ice-logs.txt", txt || "Пусто");
      toast("Логи выгружены");
    };
    tRow.append(refBtn, expChat, expLogs);
    toolsGrp.append(tRow);

    openModal("Настройки, API и инструменты · Black ICE", orGrp, ingGrp, budGrp, themeGrp, toolsGrp);
  }

  // ---------- Event Wiring ----------
  function bindEvents() {
    $("settingsBtn").onclick = openSettingsModal;
    $("toggleLeftBtn").onclick = () => {
      uiPrefs.hideLeft = !uiPrefs.hideLeft;
      savePrefs();
      applySidebars();
    };
    $("toggleRightBtn").onclick = () => {
      uiPrefs.hideRight = !uiPrefs.hideRight;
      savePrefs();
      applySidebars();
    };
    $("searchBtn").onclick = openSearchModal;
    $("closeDialog").onclick = () => $("dialog").close();
    $("messages").addEventListener("scroll", updateScrollBottomBtn, { passive: true });
    $("scrollBottomBtn").onclick = () => {
      const box = $("messages");
      state.unseenCount = 0;
      box.scrollTo({ top: box.scrollHeight, behavior: "smooth" });
      updateScrollBottomBtn();
    };

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openSearchModal();
      }
    });

    document.querySelectorAll(".mode-pill").forEach((btn) => {
      btn.onclick = async () => {
        try {
          await api("/api/mode", { method: "POST", body: JSON.stringify({ mode: btn.dataset.mode }) });
          await loadState();
        } catch (e) { toast("Ошибка смены режима: " + e.message); }
      };
    });

    document.querySelectorAll(".workflow-dock").forEach((btn) => {
      btn.onclick = () => openWorkflow(btn.dataset.view);
    });

    $("composer").onsubmit = (e) => {
      e.preventDefault();
      sendChatMessage(state.currentChannel, $("draft").value);
    };

    $("draft").onkeydown = (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        $("composer").requestSubmit();
      }
    };

    $("attachBtn").onclick = () => $("attachmentInput").click();
    $("attachmentInput").onchange = (e) => {
      addFiles(e.target.files);
      e.target.value = "";
    };
    const comp = $("composer");
    comp.ondragover = (e) => {
      if (e.dataTransfer.types.includes("Files")) {
        e.preventDefault();
        comp.classList.add("is-dragging");
      }
    };
    comp.ondragleave = (e) => {
      if (!comp.contains(e.relatedTarget)) comp.classList.remove("is-dragging");
    };
    comp.ondrop = (e) => {
      if (!e.dataTransfer.files.length) return;
      e.preventDefault();
      comp.classList.remove("is-dragging");
      addFiles(e.dataTransfer.files);
    };

    $("quickSummaryBtn").onclick = async () => {
      await switchToChat("group");
      await sendChatMessage("group", "@L3 Дай короткую сводку по состоянию всех серверов и критичным событиям.");
    };
    $("quickReviewBtn").onclick = async () => {
      await switchToChat("dm:overseer");
      await sendChatMessage("dm:overseer", "Проверь последние действия L3 и активные заявки. Всё ли безопасно?");
    };
    $("importantOnlyBtn").onclick = () => {
      state.importantOnly = !state.importantOnly;
      $("importantOnlyBtn").setAttribute("aria-pressed", String(state.importantOnly));
      renderMessages();
    };
    $("filesOnlyBtn").onclick = () => {
      state.filesOnly = !state.filesOnly;
      $("filesOnlyBtn").setAttribute("aria-pressed", String(state.filesOnly));
      renderMessages();
    };

    $("ownerNote").value = uiPrefs.note || "";
    $("ownerNote").oninput = () => {
      uiPrefs.note = $("ownerNote").value;
      $("noteSaved").textContent = savePrefs() ? "Сохранено в браузере" : "Хранилище недоступно";
    };
  }

  // ---------- Init ----------
  async function boot() {
    applyTheme(uiPrefs.theme || "arctic");
    applySidebars();
    bindEvents();
    await Promise.all([loadState(), loadLogs()]);
    await switchToChat("group");
    connectWS();
    setInterval(() => loadState().catch(() => {}), 25000);
  }

  boot().catch((e) => toast("Ошибка инициализации: " + e.message));
})();
