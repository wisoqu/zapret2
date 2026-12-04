"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

let currentState = null;
let settingsDirty = false;
let stateLoaded = false;
let polling = false;
let hiddenLogKeys = new Set();
let toastTimer = null;

const levelNames = { veryquick: "Очень быстро", quick: "Быстро", standard: "Подробно" };
const protocolNames = { http: "HTTP", tls12: "TLS 1.2", tls13: "TLS 1.3", quic: "QUIC" };
const profileNames = {
  standard: "Стандартный сетап",
  "tls-multisplit": "TLS · мультиразделение",
  "http-multisplit": "HTTP · мультиразделение",
  "quic-fake": "QUIC · фейковый пакет",
};

async function api(path, payload) {
  const options = { cache: "no-store", headers: {} };
  if (payload !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  let data;
  try {
    data = await response.json();
  } catch (_error) {
    throw new Error("Сервер вернул ответ, который не удалось прочитать.");
  }
  if (!response.ok) throw new Error(data.error || "Операция не выполнена.");
  return data;
}

function showToast(message, kind = "success") {
  const region = $("#toastRegion");
  const toast = document.createElement("div");
  toast.className = `toast${kind === "error" ? " error" : ""}`;
  const symbol = document.createElement("span");
  symbol.className = "toast-symbol";
  symbol.setAttribute("aria-hidden", "true");
  symbol.textContent = kind === "error" ? "!" : "✓";
  const text = document.createElement("span");
  text.textContent = message;
  toast.append(symbol, text);
  region.append(toast);
  window.setTimeout(() => toast.remove(), 4200);
}

function setBusyButtons(busy, canStart) {
  $("#autoButton").disabled = busy || !canStart;
  $("#randomButton").disabled = busy || !canStart;
  $$("[data-profile]").forEach((button) => { button.disabled = busy || !canStart; });
  $("#stopButton").disabled = !busy;
  const build = $("#buildButton");
  if (build) build.disabled = busy;
}

function renderStatus(state) {
  const busy = ["testing", "starting", "running", "stopping", "building"].includes(state.status);
  const statusTitle = $("#statusTitle");
  const statusSubtitle = $("#statusSubtitle");
  const statusKicker = $("#statusKicker");
  const statusMeta = $("#statusMeta");
  const livePulse = $("#livePulse");
  const visual = $("#statusVisual");
  const statusText = {
    stopped: ["Готов к запуску", "Стратегия не включена. Выберите автоподбор или готовый сетап.", "СЕЙЧАС", "Сервис остановлен"],
    testing: ["Подбираю стратегию…", "Проверяю варианты для выбранного сайта.", "АВТОПОДБОР", "Идёт проверка"],
    starting: ["Запускаю стратегию…", "Подготавливаю компоненты и правила обработки трафика.", "ЗАПУСК", "Подготовка"],
    running: ["Стратегия работает", "Трафик обрабатывается локально выбранным сетапом.", "АКТИВНО", "Сервис запущен"],
    stopping: ["Останавливаю…", "Завершаю процесс и очищаю правила этого запуска.", "ОСТАНОВКА", "Останавливаю сервис"],
    building: ["Собираю движок…", "Компиляция из исходников может занять несколько минут.", "СБОРКА", "Идёт сборка"],
    error: ["Не удалось запустить", "Проверьте требования и последние сообщения в журнале.", "ТРЕБУЕТ ВНИМАНИЯ", "Операция завершилась с ошибкой"],
  }[state.status] || ["Состояние неизвестно", "Обновите состояние или перезапустите панель.", "СОСТОЯНИЕ", "Нет данных"];

  statusTitle.textContent = statusText[0];
  statusSubtitle.textContent = statusText[1];
  statusKicker.textContent = statusText[2];
  statusMeta.textContent = statusText[3];
  livePulse.classList.toggle("is-live", busy);
  visual.classList.toggle("status-error", state.status === "error");
  if (state.status === "running" && state.selectedProfile) {
    const profile = state.profiles?.[state.selectedProfile];
    if (profile) statusSubtitle.textContent = `Профиль: ${profile.title}. Трафик обрабатывается на этом устройстве.`;
  } else if (state.status === "running" && state.action === "auto") {
    statusSubtitle.textContent = "Автоматически подобранная стратегия запущена локально.";
  }
  setBusyButtons(busy, state.capabilities?.canStart ?? false);
}

function renderCapabilities(capabilities, isDemo) {
  const notice = $("#systemNotice");
  const buildButton = $("#buildButton");
  const sidebarPlatform = $("#sidebarPlatform");
  const platformMeta = $("#platformMeta");
  const osLabel = capabilities.platform === "windows" ? "Windows" : capabilities.platform === "linux" ? "Linux" : capabilities.platform;
  sidebarPlatform.textContent = `${osLabel}${capabilities.isAdmin ? " · права есть" : " · локально"}`;
  platformMeta.textContent = capabilities.supported ? `${osLabel}${capabilities.isAdmin ? " · права администратора есть" : " · нужны права администратора"}` : "Ограниченная поддержка";

  $$(".linux-setting").forEach((element) => {
    element.classList.toggle("hidden", capabilities.platform !== "linux");
  });

  if (isDemo || (capabilities.canStart && capabilities.binaryReady)) {
    notice.classList.add("hidden");
    buildButton.classList.add("hidden");
    return;
  }

  const missing = capabilities.missing || [];
  let title = "Нужна подготовка";
  let text = "";
  if (!capabilities.supported) {
    title = "Платформа пока не поддерживается панелью";
    text = "Используйте штатный установщик zapret2 и руководство проекта для этой ОС.";
  } else if (!capabilities.isAdmin) {
    title = "Нужны права администратора";
    text = capabilities.platform === "windows"
      ? "Закройте панель и запустите webui/run-ui.ps1 от администратора."
      : "Закройте панель и запустите webui/run-ui.sh — он запросит права через sudo.";
  } else if (!capabilities.binaryReady && capabilities.platform === "linux") {
    title = "Движок ещё не собран";
    text = capabilities.canBuild
      ? "Нажмите «Собрать движок». Нужны системные dev-библиотеки; если их не хватает, журнал подскажет, чего именно. Сборка выполняется без прав root."
      : capabilities.isAdmin
        ? "Сборку нужно запускать от пользователя, владеющего checkout. Запустите webui/run-ui.sh из своей обычной учётной записи."
        : "Не найден nfqws2 и отсутствует make. Установите сборочные инструменты или подготовьте бинарный файл проекта.";
  } else {
    title = "Не выполнены системные требования";
    text = missing.length ? `Не найдено: ${missing.join(", ")}.` : "Проверьте файлы проекта и повторите попытку.";
  }
  $("#noticeTitle").textContent = title;
  $("#noticeText").textContent = text;
  notice.classList.remove("hidden");
  const showBuild = capabilities.platform === "linux" && capabilities.canBuild && !capabilities.binaryReady;
  buildButton.classList.toggle("hidden", !showBuild);
  if (showBuild) buildButton.disabled = ["testing", "starting", "running", "stopping", "building"].includes(currentState?.status);
}

function getFormSettings() {
  const current = currentState?.settings || {};
  return {
    domain: $("#domainInput").value.trim(),
    scanLevel: $("[data-scan-level].selected")?.dataset.scanLevel || current.scanLevel || "quick",
    ipVersion: $("[data-ip-version].selected")?.dataset.ipVersion || current.ipVersion || "4",
    repeats: Number($("#repeatSelect").value || 1),
    protocols: {
      http: $("#protocolHttp").checked,
      tls12: $("#protocolTls12").checked,
      tls13: $("#protocolTls13").checked,
      quic: $("#protocolQuic").checked,
    },
  };
}

function applySettings(settings) {
  if (!settings) return;
  $("#domainInput").value = settings.domain || "";
  $$("[data-scan-level]").forEach((button) => button.classList.toggle("selected", button.dataset.scanLevel === settings.scanLevel));
  $$("[data-ip-version]").forEach((button) => button.classList.toggle("selected", button.dataset.ipVersion === settings.ipVersion));
  $("#repeatSelect").value = String(settings.repeats || 1);
  const protocols = settings.protocols || {};
  $("#protocolHttp").checked = Boolean(protocols.http);
  $("#protocolTls12").checked = Boolean(protocols.tls12);
  $("#protocolTls13").checked = Boolean(protocols.tls13);
  $("#protocolQuic").checked = Boolean(protocols.quic);
  renderMetrics(settings);
}

function renderMetrics(settings) {
  if (!settings) return;
  $("#metricDomain").textContent = settings.domain || "—";
  $("#metricLevel").textContent = levelNames[settings.scanLevel] || "Быстро";
  const selected = Object.entries(settings.protocols || {}).filter(([, enabled]) => enabled).map(([key]) => protocolNames[key]);
  $("#metricProtocols").textContent = selected.join(" · ") || "Не выбраны";
}

function renderLogs(logs) {
  const list = $("#activityList");
  const visible = (logs || []).filter((item) => !hiddenLogKeys.has(`${item.time}|${item.text}`));
  if (!visible.length) {
    list.innerHTML = '<div class="empty-activity"><span class="empty-activity-icon" aria-hidden="true">⌁</span><span>Пока нет действий. Запустите автоподбор или выберите сетап выше.</span></div>';
    return;
  }
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 35;
  const fragment = document.createDocumentFragment();
  visible.forEach((item) => {
    const row = document.createElement("div");
    row.className = "activity-item";
    const time = document.createElement("span");
    time.className = "activity-time";
    time.textContent = item.time || "";
    const text = document.createElement("span");
    text.className = "activity-text";
    text.textContent = item.text || "";
    row.append(time, text);
    fragment.append(row);
  });
  list.replaceChildren(fragment);
  if (nearBottom) list.scrollTop = list.scrollHeight;
}

function renderState(state) {
  currentState = state;
  if (state.demo) $("#demoBanner").classList.remove("hidden");
  else $("#demoBanner").classList.add("hidden");
  renderStatus(state);
  renderCapabilities(state.capabilities || {}, state.demo);
  if (!settingsDirty || !stateLoaded) applySettings(state.settings);
  renderLogs(state.logs);
  stateLoaded = true;
}

async function refreshState(showError = false) {
  if (polling) return;
  polling = true;
  try {
    renderState(await api("/api/state"));
  } catch (error) {
    $("#statusTitle").textContent = "Панель недоступна";
    $("#statusSubtitle").textContent = "Убедитесь, что локальный сервер всё ещё запущен.";
    if (showError) showToast(error.message, "error");
  } finally {
    polling = false;
  }
}

function markSettingsDirty() {
  settingsDirty = true;
  $("#saveFeedback").textContent = "Есть несохранённые изменения.";
  renderMetrics(getFormSettings());
}

async function saveSettings(silent = false) {
  const fieldError = $("#domainError");
  fieldError.classList.add("hidden");
  try {
    const state = await api("/api/settings", getFormSettings());
    settingsDirty = false;
    renderState(state);
    $("#saveFeedback").textContent = "Настройки сохранены.";
    if (!silent) showToast("Настройки сохранены.");
    return true;
  } catch (error) {
    const domainIssue = /(домен|IDN|URL|IPv4|символы|пустую часть)/i.test(error.message);
    fieldError.textContent = domainIssue ? error.message : "";
    fieldError.classList.toggle("hidden", !domainIssue);
    $("#saveFeedback").textContent = "Проверьте настройки и попробуйте снова.";
    if (!silent) showToast(error.message, "error");
    return false;
  }
}

async function launch(payload) {
  if (!currentState?.capabilities?.canStart && !currentState?.demo) {
    showToast("Сначала выполните требования, показанные над панелью состояния.", "error");
    return;
  }
  if (settingsDirty && !(await saveSettings(true))) return;
  try {
    renderState(await api("/api/start", payload));
    const name = payload.type === "auto" ? "Автоподбор запущен." : payload.type === "random" ? "Экспериментальный перебор запущен." : `${profileNames[payload.profile]} запущен.`;
    showToast(name);
    document.querySelector(".status-panel").scrollIntoView({ behavior: "smooth", block: "center" });
  } catch (error) {
    showToast(error.message, "error");
  }
}

async function stopService() {
  try {
    renderState(await api("/api/stop", {}));
    showToast("Запрос на остановку отправлен.");
  } catch (error) {
    showToast(error.message, "error");
  }
}

async function buildEngine() {
  if (!currentState?.capabilities?.canBuild) return;
  try {
    renderState(await api("/api/build", {}));
    showToast("Сборка запущена. Следите за журналом.");
  } catch (error) {
    showToast(error.message, "error");
  }
}

function installListeners() {
  $("#autoButton").addEventListener("click", () => launch({ type: "auto" }));
  $("#randomButton").addEventListener("click", () => {
    const domain = $("#domainInput").value.trim() || "выбранного сайта";
    if (window.confirm(`Экспериментальный режим проверит несколько вариантов на ${domain}. Результат не гарантирован. Продолжить?`)) {
      launch({ type: "random" });
    }
  });
  $$("[data-profile]").forEach((button) => {
    button.addEventListener("click", () => launch({ type: "profile", profile: button.dataset.profile }));
  });
  $("#stopButton").addEventListener("click", stopService);
  $("#buildButton").addEventListener("click", buildEngine);
  $("#saveSettingsButton").addEventListener("click", () => saveSettings(false));
  $("#refreshButton").addEventListener("click", () => refreshState(true));
  $("#clearLogButton").addEventListener("click", () => {
    (currentState?.logs || []).forEach((item) => hiddenLogKeys.add(`${item.time}|${item.text}`));
    renderLogs(currentState?.logs || []);
    showToast("Журнал очищен на экране.");
  });

  $("#domainInput").addEventListener("input", markSettingsDirty);
  $("#repeatSelect").addEventListener("change", markSettingsDirty);
  $$(".protocol-option input").forEach((input) => input.addEventListener("change", markSettingsDirty));
  $$("[data-scan-level]").forEach((button) => button.addEventListener("click", () => {
    $$("[data-scan-level]").forEach((item) => item.classList.toggle("selected", item === button));
    markSettingsDirty();
  }));
  $$("[data-ip-version]").forEach((button) => button.addEventListener("click", () => {
    $$("[data-ip-version]").forEach((item) => item.classList.toggle("selected", item === button));
    markSettingsDirty();
  }));
  $$("[data-jump]").forEach((button) => button.addEventListener("click", () => {
    document.getElementById(button.dataset.jump)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }));

  $$("[data-nav]").forEach((link) => link.addEventListener("click", () => {
    $$("[data-nav]").forEach((item) => item.classList.toggle("active", item === link));
  }));
  const sections = ["overview", "strategies", "settings", "help"].map((id) => document.getElementById(id)).filter(Boolean);
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver((entries) => {
      const visible = entries.filter((entry) => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
      if (!visible) return;
      const activeId = visible.target.id;
      $$('[data-nav]').forEach((link) => link.classList.toggle("active", link.dataset.nav === activeId));
    }, { rootMargin: "-15% 0px -70% 0px", threshold: [0, .2, .5] });
    sections.forEach((section) => observer.observe(section));
  }
}

installListeners();
refreshState();
window.setInterval(() => refreshState(false), 1500);
