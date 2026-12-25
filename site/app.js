/* Interactive tabs, copy buttons, tool filter, and 10-locale auto-i18n for Roshi's Google Chat MCP docs */
(function () {
  "use strict";

  const SITE_LOCALES = {
    en: {
      dir: "ltr",
      skip: "Skip to main content",
      nav_overview: "Overview",
      nav_capabilities: "Capabilities",
      nav_workflows: "Sangha Automation",
      nav_privacy: "Privacy & Vault",
      nav_tools: "37 Tools",
      nav_cli: "CLI & Setup",
      nav_github: "GitHub ↗",
      lang_label: "Language",
      filter_label: "Filter 37 MCP tools",
      filter_status: "{count} tools shown",
      copy_btn: "Copy",
      copied_btn: "Copied!"
    },
    es: {
      dir: "ltr",
      skip: "Saltar al contenido principal",
      nav_overview: "Resumen",
      nav_capabilities: "Capacidades",
      nav_workflows: "Automatización",
      nav_privacy: "Privacidad y Bóveda",
      nav_tools: "37 Herramientas",
      nav_cli: "CLI y Configuración",
      nav_github: "GitHub ↗",
      lang_label: "Idioma",
      filter_label: "Filtrar 37 herramientas MCP",
      filter_status: "{count} herramientas visibles",
      copy_btn: "Copiar",
      copied_btn: "¡Copiado!"
    },
    "zh-Hans": {
      dir: "ltr",
      skip: "跳到主要内容",
      nav_overview: "概览",
      nav_capabilities: "功能",
      nav_workflows: "自动化",
      nav_privacy: "隐私与保险库",
      nav_tools: "37 个工具",
      nav_cli: "CLI 与配置",
      nav_github: "GitHub ↗",
      lang_label: "语言",
      filter_label: "筛选 37 个 MCP 工具",
      filter_status: "显示 {count} 个工具",
      copy_btn: "复制",
      copied_btn: "已复制"
    },
    hi: {
      dir: "ltr",
      skip: "मुख्य सामग्री पर जाएं",
      nav_overview: "अवलोकन",
      nav_capabilities: "क्षमताएं",
      nav_workflows: "स्वचालन",
      nav_privacy: "गोपनीयता और वॉल्ट",
      nav_tools: "37 टूल",
      nav_cli: "CLI और सेटअप",
      nav_github: "GitHub ↗",
      lang_label: "भाषा",
      filter_label: "37 MCP टूल फ़िल्टर करें",
      filter_status: "{count} टूल दिखाए गए",
      copy_btn: "कॉपी",
      copied_btn: "कॉपी हो गया!"
    },
    ar: {
      dir: "rtl",
      skip: "تخطي إلى المحتوى الرئيسي",
      nav_overview: "نظرة عامة",
      nav_capabilities: "القدرات",
      nav_workflows: "الأتمتة",
      nav_privacy: "الخصوصية والخزنة",
      nav_tools: "37 أداة",
      nav_cli: "CLI والإعداد",
      nav_github: "GitHub ↗",
      lang_label: "اللغة",
      filter_label: "تصفية 37 أداة MCP",
      filter_status: "عرض {count} أداة",
      copy_btn: "نسخ",
      copied_btn: "تم النسخ!"
    },
    pt: {
      dir: "ltr",
      skip: "Ir para o conteúdo principal",
      nav_overview: "Visão Geral",
      nav_capabilities: "Recursos",
      nav_workflows: "Automação",
      nav_privacy: "Privacidade e Cofre",
      nav_tools: "37 Ferramentas",
      nav_cli: "CLI e Configuração",
      nav_github: "GitHub ↗",
      lang_label: "Idioma",
      filter_label: "Filtrar 37 ferramentas MCP",
      filter_status: "{count} ferramentas visíveis",
      copy_btn: "Copiar",
      copied_btn: "Copiado!"
    },
    fr: {
      dir: "ltr",
      skip: "Aller au contenu principal",
      nav_overview: "Aperçu",
      nav_capabilities: "Capacités",
      nav_workflows: "Automatisation",
      nav_privacy: "Confidentialité & Coffre",
      nav_tools: "37 Outils",
      nav_cli: "CLI et Configuration",
      nav_github: "GitHub ↗",
      lang_label: "Langue",
      filter_label: "Filtrer 37 outils MCP",
      filter_status: "{count} outils affichés",
      copy_btn: "Copier",
      copied_btn: "Copié !"
    },
    ja: {
      dir: "ltr",
      skip: "メインコンテンツへ移動",
      nav_overview: "概要",
      nav_capabilities: "機能",
      nav_workflows: "自動化",
      nav_privacy: "プライバシーと保管庫",
      nav_tools: "37個のツール",
      nav_cli: "CLIと設定",
      nav_github: "GitHub ↗",
      lang_label: "言語",
      filter_label: "37個のMCPツールを絞り込む",
      filter_status: "{count}件のツールを表示",
      copy_btn: "コピー",
      copied_btn: "コピーしました"
    },
    ko: {
      dir: "ltr",
      skip: "본문으로 건너뛰기",
      nav_overview: "개요",
      nav_capabilities: "기능",
      nav_workflows: "자동화",
      nav_privacy: "개인정보 및 보관함",
      nav_tools: "37개 도구",
      nav_cli: "CLI 및 설정",
      nav_github: "GitHub ↗",
      lang_label: "언어",
      filter_label: "37개 MCP 도구 필터링",
      filter_status: "{count}개 도구 표시됨",
      copy_btn: "복사",
      copied_btn: "복사됨!"
    },
    de: {
      dir: "ltr",
      skip: "Zum Hauptinhalt springen",
      nav_overview: "Übersicht",
      nav_capabilities: "Funktionen",
      nav_workflows: "Automatisierung",
      nav_privacy: "Datenschutz & Tresor",
      nav_tools: "37 Werkzeuge",
      nav_cli: "CLI & Einrichtung",
      nav_github: "GitHub ↗",
      lang_label: "Sprache",
      filter_label: "37 MCP-Werkzeuge filtern",
      filter_status: "{count} Werkzeuge angezeigt",
      copy_btn: "Kopieren",
      copied_btn: "Kopiert!"
    }
  };

  const LOCALE_LABELS = {
    en: "English",
    es: "Español",
    "zh-Hans": "简体中文",
    hi: "हिन्दी",
    ar: "العربية",
    pt: "Português",
    fr: "Français",
    ja: "日本語",
    ko: "한국어",
    de: "Deutsch"
  };

  const STORAGE_KEY = "roshi_gchat_site_lang";

  function resolveLocale(candidates) {
    const list = Array.isArray(candidates) ? candidates : [candidates];
    for (const raw of list) {
      if (!raw || typeof raw !== "string") continue;
      const tag = raw.trim();
      if (!tag) continue;
      if (SITE_LOCALES[tag]) return tag;
      const lower = tag.toLowerCase();
      for (const key of Object.keys(SITE_LOCALES)) {
        if (key.toLowerCase() === lower) return key;
      }
      try {
        const loc = typeof Intl !== "undefined" && Intl.Locale ? new Intl.Locale(tag) : null;
        if (loc) {
          if (loc.language === "zh") return "zh-Hans";
          if (SITE_LOCALES[loc.language]) return loc.language;
        }
      } catch (_) {
        /* ignore malformed locale candidate */
      }
      const base = lower.split("-")[0];
      if (base === "zh") return "zh-Hans";
      if (SITE_LOCALES[base]) return base;
    }
    return "en";
  }

  function detectInitialLocale() {
    try {
      const urlLang = new URLSearchParams(window.location.search).get("lang");
      if (urlLang) return resolveLocale(urlLang);
    } catch (_) {
      /* ignore URL parsing failure */
    }
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) return resolveLocale(saved);
    } catch (_) {
      /* ignore storage restrictions */
    }
    const navList = [];
    if (typeof navigator !== "undefined") {
      if (Array.isArray(navigator.languages)) navList.push(...navigator.languages);
      if (navigator.language) navList.push(navigator.language);
    }
    return resolveLocale(navList);
  }

  function applyLocale(localeCode, persist) {
    const code = resolveLocale(localeCode);
    const dict = SITE_LOCALES[code] || SITE_LOCALES.en;
    document.documentElement.lang = code;
    document.documentElement.dir = dict.dir || "ltr";
    if (persist) {
      try {
        window.localStorage.setItem(STORAGE_KEY, code);
      } catch (_) {
        /* ignore storage restrictions */
      }
    }

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && dict[key]) {
        el.textContent = dict[key];
      }
    });

    const selectEl = document.getElementById("site-lang-select");
    if (selectEl && selectEl.value !== code) {
      selectEl.value = code;
    }
    const labelEl = document.getElementById("site-lang-label");
    if (labelEl) {
      labelEl.textContent = dict.lang_label || "Language";
    }
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      if (!btn.dataset.copyState) {
        btn.textContent = dict.copy_btn || "Copy";
      }
    });
    return code;
  }

  function injectLanguageSwitcher(currentCode) {
    const headerInner = document.querySelector(".header-inner");
    if (!headerInner || document.getElementById("site-lang-select")) return;

    const wrap = document.createElement("div");
    wrap.className = "lang-picker";

    const label = document.createElement("label");
    label.id = "site-lang-label";
    label.className = "sr-only";
    label.setAttribute("for", "site-lang-select");
    label.textContent = (SITE_LOCALES[currentCode] || SITE_LOCALES.en).lang_label;

    const select = document.createElement("select");
    select.id = "site-lang-select";
    select.className = "site-lang-select";
    select.setAttribute("aria-label", "Language");

    Object.keys(SITE_LOCALES).forEach((code) => {
      const opt = document.createElement("option");
      opt.value = code;
      opt.textContent = LOCALE_LABELS[code] || code;
      if (code === currentCode) opt.selected = true;
      select.appendChild(opt);
    });

    select.addEventListener("change", () => {
      const next = applyLocale(select.value, true);
      updateToolFilterCount(next);
    });

    wrap.appendChild(label);
    wrap.appendChild(select);
    headerInner.appendChild(wrap);
  }

  function updateToolFilterCount(localeCode) {
    const statusEl = document.getElementById("filter-status");
    if (!statusEl) return;
    const rows = Array.from(document.querySelectorAll("[data-tool-row]"));
    const visible = rows.filter((row) => !row.hidden).length;
    const dict = SITE_LOCALES[localeCode || document.documentElement.lang] || SITE_LOCALES.en;
    statusEl.textContent = (dict.filter_status || "{count} tools shown").replace("{count}", String(visible));
  }

  window.RoshiGoogleChatSiteI18n = {
    locales: Object.keys(SITE_LOCALES),
    resolveLocale: resolveLocale,
    applyLocale: applyLocale
  };

  document.addEventListener("DOMContentLoaded", () => {
    const initialLocale = detectInitialLocale();
    injectLanguageSwitcher(initialLocale);
    applyLocale(initialLocale, false);

    const filterInput = document.getElementById("tool-filter");
    if (filterInput) {
      const rows = Array.from(document.querySelectorAll("[data-tool-row]"));
      const onFilter = () => {
        const q = filterInput.value.trim().toLowerCase();
        rows.forEach((row) => {
          row.hidden = q.length > 0 && !row.textContent.toLowerCase().includes(q);
        });
        updateToolFilterCount(document.documentElement.lang);
      };
      filterInput.addEventListener("input", onFilter);
      updateToolFilterCount(initialLocale);
    }

    const tabButtons = Array.from(document.querySelectorAll("[data-install-tab]"));
    const tabPanels = Array.from(document.querySelectorAll("[data-install-panel]"));

    function activateTab(btn, shouldFocus) {
      const target = btn.getAttribute("data-install-tab");
      tabButtons.forEach((b) => {
        const selected = b === btn;
        b.setAttribute("aria-selected", String(selected));
        b.setAttribute("tabindex", selected ? "0" : "-1");
      });
      tabPanels.forEach((panel) => {
        panel.hidden = panel.getAttribute("data-install-panel") !== target;
      });
      if (shouldFocus) btn.focus();
    }

    tabButtons.forEach((btn, idx) => {
      if (!btn.hasAttribute("tabindex")) {
        btn.setAttribute("tabindex", btn.getAttribute("aria-selected") === "true" ? "0" : "-1");
      }
      btn.addEventListener("click", () => activateTab(btn, false));
      btn.addEventListener("keydown", (ev) => {
        if (!tabButtons.length) return;
        const isRtl = document.documentElement.dir === "rtl";
        let nextIdx = -1;
        if (ev.key === "ArrowRight") {
          nextIdx = isRtl
            ? (idx - 1 + tabButtons.length) % tabButtons.length
            : (idx + 1) % tabButtons.length;
        } else if (ev.key === "ArrowLeft") {
          nextIdx = isRtl
            ? (idx + 1) % tabButtons.length
            : (idx - 1 + tabButtons.length) % tabButtons.length;
        } else if (ev.key === "Home") {
          nextIdx = 0;
        } else if (ev.key === "End") {
          nextIdx = tabButtons.length - 1;
        }
        if (nextIdx >= 0) {
          ev.preventDefault();
          activateTab(tabButtons[nextIdx], true);
        }
      });
    });

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const selector = btn.getAttribute("data-copy-target");
        const el = selector ? document.querySelector(selector) : null;
        if (!el) return;
        const dict = SITE_LOCALES[document.documentElement.lang] || SITE_LOCALES.en;
        try {
          await navigator.clipboard.writeText(el.textContent || "");
          btn.dataset.copyState = "copied";
          btn.textContent = dict.copied_btn || "Copied!";
          window.setTimeout(() => {
            delete btn.dataset.copyState;
            const currentDict = SITE_LOCALES[document.documentElement.lang] || SITE_LOCALES.en;
            btn.textContent = currentDict.copy_btn || "Copy";
          }, 1600);
        } catch (_) {
          /* clipboard unavailable */
        }
      });
    });
  });
})();
