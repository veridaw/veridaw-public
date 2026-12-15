import init, {
  BrowserProjectSession,
  audit_ableton_browser_json,
  preflight_ableton_als_bytes,
  veridaw_wasm_info_json,
  verify_audio_against_certificate_json,
  verify_audio_bytes,
  verify_certificate_json,
  verify_registry_bytes,
  verify_status_index_json,
} from "./pkg/wasm_verifier.js?v=20261215a";
import { I18N, SUPPORTED_LANGS, detectBrowserLanguage } from "./i18n.js?v=20261215a";
import {
  buildCollectorCardSvg,
  buildDiscStickerSvg,
  buildWebBadgeSvg,
  renderSvgToPngDataUrl,
  svgToDataUri,
  triggerDownload,
} from "./collector_seal.js?v=20261215a";

const WASM_BINARY_URL = new URL("./pkg/wasm_verifier_bg.wasm?v=20261215a", import.meta.url);
const LAUNCH_FILM_URLS = {
  fr: "https://youtu.be/FnJgJexUaXs",
  en: "https://youtu.be/tbJOAfDrU5g",
};

const DEMO_SHOWCASE_KEY_ID = "veridaw-demo-showcase-v1";
const DEMO_SHOWCASE_PUBLIC_KEY =
  "76258495efb5c2a18985f4c1e1ed1883fc41c747694d665b014816fbb6656e0a";

function parseHashState() {
  const raw = window.location.hash.replace(/^#/, "");
  const detected = detectBrowserLanguage();
  if (!raw) return { lang: detected, hasExplicitLang: false, v1: null, id: null };
  const parts = raw.split("&");
  let lang = detected;
  let hasExplicitLang = false;
  let v1 = null;
  let id = null;
  for (const part of parts) {
    if (SUPPORTED_LANGS.includes(part)) {
      lang = part;
      hasExplicitLang = true;
    } else if (part.startsWith("v1=") && part.length > 3) {
      v1 = part.slice(3);
    } else if (part.startsWith("id=") && part.length > 3) {
      id = decodeURIComponent(part.slice(3)).trim();
    }
  }
  return { lang, hasExplicitLang, v1, id };
}

function encodeBase64Url(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64Url(b64u) {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

const initialHash = parseHashState();

const state = {
  lang: initialHash.lang,
  activeTab: "verify",
  wasmReady: false,
  wasmInfo: null,
  statusIndexJson: null,
  registryBytes: null,
  indexReport: null,
  registryReport: null,
  lastAction: null,
  loadedCertificateJson: null,
  activeCollectorMeta: null,
  studioAlsName: null,
  studioAlsBytes: null,
  studioAlsMtimeSec: null,
  studioFolderMode: false,
  studioFolderName: null,
  studioFolderRootAls: [],
  studioFolderBackups: [],
  studioFolderAmxds: [],
  studioFolderStems: [],
  studioManualStems: [],
  studioTapJson: null,
  studioTapName: null,
  studioFolderFilesByLower: new Map(),
  studioMasterName: null,
  studioMasterBytes: null,
  studioPreflight: null,
  studioAuditReport: null,
  studioDigestJson: null,
};

const el = {
  trustPill: () => document.getElementById("trustPill"),
  langSelect: () => document.getElementById("langSelect"),
  heroFilmBtn: () => document.getElementById("heroFilmBtn"),
  footerFilmLink: () => document.getElementById("footerFilmLink"),
  tabVerify: () => document.getElementById("tabVerify"),
  tabStudio: () => document.getElementById("tabStudio"),
  verifyPanel: () => document.getElementById("verifyPanel"),
  studioPanel: () => document.getElementById("studioPanel"),
  pinnedKeyChip: () => document.getElementById("pinnedKeyChip"),
  dropzone: () => document.getElementById("dropzone"),
  fileInput: () => document.getElementById("fileInput"),
  matchAudioInput: () => document.getElementById("matchAudioInput"),
  pickFileBtn: () => document.getElementById("pickFileBtn"),
  loadDemoCertBtn: () => document.getElementById("loadDemoCertBtn"),
  verifyPortalBtn: () => document.getElementById("verifyPortalBtn"),
  certActionsDock: () => document.getElementById("certActionsDock"),
  copyVerifyLinkBtn: () => document.getElementById("copyVerifyLinkBtn"),
  matchAudioCertBtn: () => document.getElementById("matchAudioCertBtn"),
  collectorSealShowcase: () => document.getElementById("collectorSealShowcase"),
  collectorSealPreview: () => document.getElementById("collectorSealPreview"),
  downloadCollectorCardBtn: () => document.getElementById("downloadCollectorCardBtn"),
  downloadStickerBtn: () => document.getElementById("downloadStickerBtn"),
  copyWebBadgeBtn: () => document.getElementById("copyWebBadgeBtn"),
  downloadWebBadgeSvgBtn: () => document.getElementById("downloadWebBadgeSvgBtn"),
  progressWrap: () => document.getElementById("progressWrap"),
  progressLabel: () => document.getElementById("progressLabel"),
  progressPercent: () => document.getElementById("progressPercent"),
  progressBar: () => document.getElementById("progressBar"),
  progressTrack: () => document.getElementById("progressTrack"),
  resultCard: () => document.getElementById("resultCard"),
  resultModeLabel: () => document.getElementById("resultModeLabel"),
  resultHeadline: () => document.getElementById("resultHeadline"),
  statusBadge: () => document.getElementById("statusBadge"),
  metricsGrid: () => document.getElementById("metricsGrid"),
  expertMetricsGrid: () => document.getElementById("expertMetricsGrid"),
  rawProofJson: () => document.getElementById("rawProofJson"),
  studioFolderDrop: () => document.getElementById("studioFolderDrop"),
  studioFolderInput: () => document.getElementById("studioFolderInput"),
  studioFolderLabel: () => document.getElementById("studioFolderLabel"),
  studioAlsSelectWrap: () => document.getElementById("studioAlsSelectWrap"),
  studioAlsSelect: () => document.getElementById("studioAlsSelect"),
  studioSingleAlsBtn: () => document.getElementById("studioSingleAlsBtn"),
  studioAlsInput: () => document.getElementById("studioAlsInput"),
  studioMasterDrop: () => document.getElementById("studioMasterDrop"),
  studioMasterInput: () => document.getElementById("studioMasterInput"),
  studioMasterLabel: () => document.getElementById("studioMasterLabel"),
  studioStemsDrop: () => document.getElementById("studioStemsDrop"),
  studioStemsInput: () => document.getElementById("studioStemsInput"),
  studioStemsLabel: () => document.getElementById("studioStemsLabel"),
  studioStemsMultiFilesBtn: () => document.getElementById("studioStemsMultiFilesBtn"),
  studioStemsFilesInput: () => document.getElementById("studioStemsFilesInput"),
  studioStemsClearBtn: () => document.getElementById("studioStemsClearBtn"),
  studioPreflightBox: () => document.getElementById("studioPreflightBox"),
  studioPreflightMsg: () => document.getElementById("studioPreflightMsg"),
  studioPreflightGrid: () => document.getElementById("studioPreflightGrid"),
  studioTrackAdviceWrap: () => document.getElementById("studioTrackAdviceWrap"),
  studioTrackAdviceTitle: () => document.getElementById("studioTrackAdviceTitle"),
  studioTrackAdviceList: () => document.getElementById("studioTrackAdviceList"),
  studioStepsList: () => document.getElementById("studioStepsList"),
  runStudioAuditBtn: () => document.getElementById("runStudioAuditBtn"),
  downloadDigestBtn: () => document.getElementById("downloadDigestBtn"),
  studioProgressWrap: () => document.getElementById("studioProgressWrap"),
  studioProgressLabel: () => document.getElementById("studioProgressLabel"),
  studioProgressPercent: () => document.getElementById("studioProgressPercent"),
  studioProgressBar: () => document.getElementById("studioProgressBar"),
  studioProgressTrack: () => document.getElementById("studioProgressTrack"),
  studioResultBox: () => document.getElementById("studioResultBox"),
  studioResultHeadline: () => document.getElementById("studioResultHeadline"),
  studioStatusBadge: () => document.getElementById("studioStatusBadge"),
  studioMetricsGrid: () => document.getElementById("studioMetricsGrid"),
  studioExpertMetricsGrid: () => document.getElementById("studioExpertMetricsGrid"),
  studioRawDigestJson: () => document.getElementById("studioRawDigestJson"),
};

function t(key, ...args) {
  const dict = I18N[state.lang] || I18N.en;
  const val = dict[key] ?? I18N.en[key];
  return typeof val === "function" ? val(...args) : val;
}

function setLanguage(lang, updateHash = true) {
  state.lang = SUPPORTED_LANGS.includes(lang) ? lang : "en";
  document.documentElement.lang = state.lang;
  const sel = el.langSelect();
  if (sel && sel.value !== state.lang) sel.value = state.lang;

  const activeDict = I18N[state.lang] || I18N.en;
  for (const node of document.querySelectorAll("[data-i18n]")) {
    const key = node.getAttribute("data-i18n");
    const translated = activeDict[key] ?? I18N.en[key];
    if (key && typeof translated === "string") {
      node.textContent = translated;
    }
  }
  updateTrustPill();
  const filmHref = state.lang === "fr" ? LAUNCH_FILM_URLS.fr : LAUNCH_FILM_URLS.en;
  const heroFilm = el.heroFilmBtn();
  if (heroFilm) heroFilm.href = filmHref;
  const footerFilm = el.footerFilmLink();
  if (footerFilm) footerFilm.href = filmHref;

  if (updateHash) {
    const parsedHash = parseHashState();
    let targetHash = `#${state.lang}`;
    if (parsedHash.v1) targetHash = `#${state.lang}&v1=${parsedHash.v1}`;
    else if (parsedHash.id) targetHash = `#${state.lang}&id=${encodeURIComponent(parsedHash.id)}`;
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, "", targetHash);
    }
  }

  if (state.lastAction) {
    renderResult(state.lastAction.mode, state.lastAction.name, state.lastAction.payload);
  }
  if (state.studioPreflight) renderStudioPreflight(state.studioPreflight);
  if (state.studioAuditReport) renderStudioAuditResult(state.studioAuditReport);
  if (state.studioFolderMode && state.studioFolderName) {
    el.studioFolderLabel().textContent = `✓ ${state.studioFolderName} (${state.studioAlsName || ""})`;
  } else if (state.studioAlsName) {
    el.studioFolderLabel().textContent = `✓ ${state.studioAlsName}`;
  }
  if (state.studioMasterName) el.studioMasterLabel().textContent = `✓ ${state.studioMasterName}`;
}

function setActiveTab(tabName) {
  state.activeTab = tabName === "studio" ? "studio" : "verify";
  const isStudio = state.activeTab === "studio";
  el.tabVerify().setAttribute("aria-selected", String(!isStudio));
  el.tabStudio().setAttribute("aria-selected", String(isStudio));
  el.verifyPanel().hidden = isStudio;
  el.studioPanel().hidden = !isStudio;
}

function setProgress(pct, label) {
  const wrap = el.progressWrap();
  wrap.hidden = false;
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  el.progressBar().style.width = `${clamped}%`;
  el.progressPercent().textContent = `${clamped} %`;
  el.progressLabel().textContent = label;
  el.progressTrack().setAttribute("aria-valuenow", String(clamped));
}

function updateTrustPill() {
  const pill = el.trustPill();
  if (!state.wasmReady) {
    pill.setAttribute("data-state", "loading");
    pill.textContent = t("trustLoading");
    return;
  }
  if (state.indexReport?.ok && state.registryReport?.ok) {
    pill.setAttribute("data-state", "verified");
    pill.textContent = t("trustSimpleReady");
  } else {
    pill.setAttribute("data-state", "error");
    pill.textContent = t("trustError");
  }
}

function statusTone(status, ok) {
  if (!ok) return "danger";
  if (status === "VALID" || status === "ANCHORS_OK") return "valid";
  if (status === "PROVISIONAL" || status === "REEXAMINATION_REQUIRED") return "warn";
  if (status === "REVOKED") return "danger";
  return "muted";
}

function humanStatusLabel(status, isOk) {
  if (!isOk) return "ERROR";
  if (status === "VALID") return t("statusValidHuman");
  if (status === "PROVISIONAL") return t("statusProvHuman");
  if (status === "REVOKED") return t("statusRevokedHuman");
  if (status === "REEXAMINATION_REQUIRED") return t("statusReexamHuman");
  return t("unindexed");
}

function formatTierLabel(tier) {
  const norm = String(tier || "").trim().toUpperCase();
  if (norm === "GOLD") return t("tierGoldLabel");
  if (norm === "SILVER") return t("tierSilverLabel");
  if (norm === "BRONZE") return t("tierBronzeLabel");
  if (norm === "REJECTED") return t("tierRejectedLabel");
  return String(tier || "—");
}

function addMetric(grid, label, value) {
  const box = document.createElement("div");
  box.className = "metric-item";
  const lbl = document.createElement("span");
  lbl.className = "metric-label";
  lbl.textContent = label;
  const val = document.createElement("span");
  val.className = "metric-value";
  val.textContent = value;
  box.append(lbl, val);
  grid.appendChild(box);
}

function resolveCraftDesignation(cp) {
  if (!cp) return null;
  const raw = String(cp.craft_designation || "").trim().toUpperCase();
  if (raw === "PURE_HUMAN_CRAFT" || raw === "PUREHUMANCRAFT") return "PURE_HUMAN_CRAFT";
  if (raw === "HUMAN_WITH_TECH_ASSIST" || raw === "HUMANWITHTECHASSIST") return "HUMAN_WITH_TECH_ASSIST";
  if (raw === "CO_ASSISTED_COMPOSITION" || raw === "COASSISTEDCOMPOSITION") return "CO_ASSISTED_COMPOSITION";
  if (raw === "AUTONOMOUS_AI_REJECTED" || raw === "AUTONOMOUSAIREJECTED") return "AUTONOMOUS_AI_REJECTED";
  const tierUp = String(cp.tier || "").trim().toUpperCase();
  if (tierUp === "VETO" || tierUp === "REJECTED") return "AUTONOMOUS_AI_REJECTED";
  return cp.has_class_b_assist_mention ? "HUMAN_WITH_TECH_ASSIST" : "PURE_HUMAN_CRAFT";
}

function formatCraftLabel(designation) {
  switch (designation) {
    case "PURE_HUMAN_CRAFT":
      return t("craftPureHuman");
    case "HUMAN_WITH_TECH_ASSIST":
      return t("craftTechAssist");
    case "CO_ASSISTED_COMPOSITION":
      return t("craftCoAssisted");
    case "AUTONOMOUS_AI_REJECTED":
      return t("craftAiRejected");
    default:
      return "—";
  }
}

function formatCraftShort(designation) {
  switch (designation) {
    case "PURE_HUMAN_CRAFT":
      return t("craftBadgePure");
    case "HUMAN_WITH_TECH_ASSIST":
      return t("craftBadgeTech");
    case "CO_ASSISTED_COMPOSITION":
      return t("craftBadgeCo");
    case "AUTONOMOUS_AI_REJECTED":
      return t("craftBadgeAi");
    default:
      return "";
  }
}

function lookupIndexedEntryById(certId) {
  if (!state.indexReport?.ok || !state.statusIndexJson || !certId) return null;
  try {
    const parsed = JSON.parse(state.statusIndexJson);
    const entries = parsed?.payload?.entries_by_pcm_blake3 || {};
    const want = String(certId).trim().toUpperCase();
    for (const [pcmBlake3, entry] of Object.entries(entries)) {
      if (String(entry?.certificate_id || "").trim().toUpperCase() === want) {
        return { pcmBlake3, entry };
      }
    }
  } catch {
    return null;
  }
  return null;
}

function compactCertJsonForUrl(certJson) {
  try {
    const obj = JSON.parse(certJson);
    const compact = {
      payload: obj.payload,
      ed25519_signature: obj.ed25519_signature,
    };
    return JSON.stringify(compact);
  } catch {
    return certJson;
  }
}

function buildShareableVerifyUrl(cp, certJson) {
  const origin = window.location.origin && window.location.origin !== "null" ? window.location.origin : "https://veridaw.org";
  const pathname = origin.startsWith("http://127.0.0.1") ? window.location.pathname : "/";
  const base = origin.startsWith("http://127.0.0.1") ? `${origin}${pathname}` : "https://veridaw.org/";
  const indexed = cp?.certificate_id ? lookupIndexedEntryById(cp.certificate_id) : null;
  if (indexed && String(indexed.entry?.status || "").toUpperCase() === "VALID") {
    return `${base}#id=${encodeURIComponent(indexed.entry.certificate_id)}`;
  }
  if (certJson) {
    const compact = compactCertJsonForUrl(certJson);
    if (compact.length <= 2100) {
      return `${base}#v1=${encodeBase64Url(compact)}`;
    }
  }
  return "https://veridaw.org/";
}

function renderResult(mode, fileName, payload) {
  state.lastAction = { mode, name: fileName, payload };
  const card = el.resultCard();
  card.hidden = false;

  const grid = el.metricsGrid();
  grid.textContent = "";
  const expertGrid = el.expertMetricsGrid();
  if (expertGrid) expertGrid.textContent = "";

  el.certActionsDock().hidden = !state.loadedCertificateJson;
  if (el.collectorSealShowcase()) el.collectorSealShowcase().hidden = true;
  state.activeCollectorMeta = null;

  if (mode === "portal") {
    el.resultModeLabel().textContent = t("portalMode");
    const allOk = Boolean(payload.index?.ok && payload.registry?.ok);
    el.resultHeadline().textContent = allOk ? t("portalHeadlineOk") : t("errorHeadline");
    const pqPortalOk = Boolean(payload.index?.pq_verified && payload.registry?.pq_verified);
    const badgeText = allOk ? (pqPortalOk ? "Ed25519 + SLH-DSA VERIFIED" : "Ed25519 VERIFIED") : "ERROR";
    el.statusBadge().textContent = badgeText;
    el.statusBadge().setAttribute("data-tone", statusTone("ANCHORS_OK", allOk));
    el.statusBadge().removeAttribute("data-tier");

    addMetric(grid, t("lblAuthorityKey"), payload.info.pinned_authority_key_id || "—");
    addMetric(
      grid,
      t("lblPqHybrid"),
      pqPortalOk ? t("pqHybridOk", payload.info.pq_algorithm) : t("pqLegacyOnly"),
    );
    if (expertGrid) {
      addMetric(
        expertGrid,
        t("lblAuthorityKey"),
        `${payload.info.pinned_authority_key_id} (${payload.info.pinned_authority_public_key.slice(0, 12)}…)`,
      );
      addMetric(expertGrid, t("lblRegistryVer"), payload.registry.registry_version || "—");
      addMetric(expertGrid, t("lblSaltedCount"), String(payload.registry.entry_count ?? 0));
      addMetric(expertGrid, t("lblIndexSeq"), `#${payload.index.index_sequence ?? "—"}`);
    }
    el.rawProofJson().textContent = JSON.stringify(payload, null, 2);
    return;
  }

  const isOk = Boolean(payload.ok);
  const effectiveStatus = payload.effective_status || (isOk ? t("unindexed") : "ERROR");
  const badgeTone = statusTone(payload.effective_status, isOk);
  const tierNorm = String(payload.certificate?.payload?.tier || "").trim().toUpperCase();
  const isTamper = !isOk && /mismatch|tamper|corrupt|c2pa/i.test(String(payload.error || ""));
  el.resultModeLabel().textContent = payload.verification_mode || mode;
  if (!isOk) {
    el.statusBadge().textContent = isTamper ? t("badgeModifiedRejected") : "ERROR";
  } else if (mode === "demo") {
    el.statusBadge().textContent = `DEMO · ${tierNorm || "GOLD"}`;
  } else if (tierNorm && payload.certificate?.payload?.score_total != null && effectiveStatus === "VALID") {
    el.statusBadge().textContent = `${tierNorm} · ${payload.certificate.payload.score_total}/100`;
  } else if (effectiveStatus === "VALID") {
    el.statusBadge().textContent = t("badgeCertifiedHuman");
  } else {
    el.statusBadge().textContent = effectiveStatus;
  }
  el.statusBadge().setAttribute("data-tone", badgeTone);
  if (isOk && (tierNorm === "GOLD" || tierNorm === "SILVER" || tierNorm === "BRONZE")) {
    el.statusBadge().setAttribute("data-tier", tierNorm.toLowerCase());
  } else {
    el.statusBadge().removeAttribute("data-tier");
  }

  if (!isOk) {
    el.resultHeadline().textContent = isTamper
      ? t("tamperSimpleHeadline")
      : `${t("errorHeadline")}: ${fileName}`;
    addMetric(
      grid,
      t("lblEffectiveStatus"),
      isTamper ? t("tamperSimpleDetail") : payload.error || "Unknown verification error",
    );
    if (expertGrid) {
      addMetric(expertGrid, "File", fileName);
      addMetric(expertGrid, "Detail", payload.error || "Unknown verification error");
    }
    el.rawProofJson().textContent = JSON.stringify(payload, null, 2);
    return;
  }

  el.resultHeadline().textContent =
    mode === "demo"
      ? `${t("demoHeadlinePrefix")}${fileName}`
      : mode === "indexed"
        ? `${t("indexedCertHeadlinePrefix")}${fileName}`
        : mode === "certificate"
          ? `${t("certHeadlinePrefix")}${fileName}`
          : mode === "match"
            ? `${t("matchHeadlinePrefix")}${fileName}`
            : `${t("audioHeadlinePrefix")}${fileName}`;

  addMetric(grid, t("lblEffectiveStatus"), humanStatusLabel(payload.effective_status, isOk));
  if (payload.certificate?.payload) {
    const cp = payload.certificate.payload;
    addMetric(grid, t("lblTierScore"), `${formatTierLabel(cp.tier)} (${cp.score_total}/100)`);
    addMetric(grid, t("lblCraftDesignation"), formatCraftLabel(resolveCraftDesignation(cp)));

    const canShowCollector =
      isOk &&
      (tierNorm === "GOLD" || tierNorm === "SILVER" || tierNorm === "BRONZE") &&
      (effectiveStatus === "VALID" || mode === "demo");
    if (canShowCollector && el.collectorSealShowcase() && el.collectorSealPreview()) {
      const certId = String(cp.certificate_id || "VDAW-VERIFIED");
      const scoreNum = Number(cp.score_total ?? 0);
      const isDemoSeal = mode === "demo";
      const issuedTs = Number(cp.issued_at_utc || cp.updated_at_utc || 0);
      const issuedDate =
        issuedTs > 0
          ? new Date(issuedTs * 1000).toISOString().slice(0, 10)
          : new Date().toISOString().slice(0, 10);
      const verifyUrl = buildShareableVerifyUrl(cp, state.loadedCertificateJson);
      const craftLabel = formatCraftLabel(resolveCraftDesignation(cp));
      state.activeCollectorMeta = {
        tier: tierNorm,
        certificateId: certId,
        scoreTotal: scoreNum,
        craftLabel,
        verifyUrl,
        issuedDate,
        isDemo: isDemoSeal,
      };
      el.collectorSealPreview().src = svgToDataUri(
        buildDiscStickerSvg({ tier: tierNorm, certificateId: certId, isDemo: isDemoSeal }),
      );
      el.collectorSealShowcase().setAttribute("data-tier", tierNorm.toLowerCase());
      el.collectorSealShowcase().hidden = false;
      el.copyWebBadgeBtn().textContent = t("copyWebBadgeBtn");
    }
  }
  if (mode === "match") {
    const matchDesc = payload.pcm_exact_match
      ? t("exactPcmLabel")
      : payload.perceptual_match
        ? t("perceptualMatchLabel")
        : t("mismatchLabel");
    const simStr =
      payload.perceptual_similarity != null
        ? `${(Number(payload.perceptual_similarity) * 100).toFixed(1)} % (${matchDesc})`
        : matchDesc;
    addMetric(grid, t("lblPerceptualSim"), simStr);
  }

  if (expertGrid) {
    addMetric(
      expertGrid,
      t("lblPqHybrid"),
      payload.pq_verified ? t("pqHybridOk", payload.pq_algorithm) : t("pqLegacyOnly"),
    );
    if (payload.certificate?.payload?.scoring_profile === "structural_composition") {
      addMetric(expertGrid, t("studioProfileLbl"), t("profileStructuralLabel"));
    }
    if (payload.pcm_format) {
      const f = payload.pcm_format;
      addMetric(
        expertGrid,
        t("lblFormat"),
        `${f.sample_rate_hz} Hz · ${f.channels} ch · ${Number(f.duration_seconds).toFixed(2)} s`,
      );
    }
    if (mode === "audio") {
      addMetric(expertGrid, t("lblC2pa"), payload.has_veridaw_assertion ? t("yes") : t("no"));
      if (payload.c2pa_envelope_valid != null) {
        addMetric(
          expertGrid,
          "C2PA Envelope",
          payload.c2pa_envelope_valid ? t("yes") : t("no"),
        );
      }
    }
    addMetric(expertGrid, t("lblPcmHash"), payload.pcm_audio_blake3 || "—");
    if (payload.revocation_index_sequence != null) {
      addMetric(expertGrid, t("lblIndexSeq"), `#${payload.revocation_index_sequence}`);
    }
  }
  el.rawProofJson().textContent = JSON.stringify(payload, null, 2);
}

async function loadPortalTrustAnchors() {
  const [infoRaw, idxResp, regResp] = await Promise.all([
    Promise.resolve(veridaw_wasm_info_json()),
    fetch("./data/status_index.signed.json", { cache: "no-store" }),
    fetch("./data/plugins_registry.bin", { cache: "no-store" }),
  ]);
  if (!idxResp.ok) throw new Error(`HTTP ${idxResp.status} fetching status_index.signed.json`);
  if (!regResp.ok) throw new Error(`HTTP ${regResp.status} fetching plugins_registry.bin`);

  const idxText = await idxResp.text();
  const regBytes = new Uint8Array(await regResp.arrayBuffer());

  state.wasmInfo = JSON.parse(infoRaw);
  state.statusIndexJson = idxText;
  state.registryBytes = regBytes;
  state.indexReport = JSON.parse(verify_status_index_json(idxText, null));
  state.registryReport = JSON.parse(verify_registry_bytes(regBytes, null));
  state.wasmReady = true;

  const pk = state.wasmInfo.pinned_authority_public_key;
  const pqId = state.wasmInfo.pinned_pq_authority_key_id || "veridaw-pq-2026-v1";
  el.pinnedKeyChip().textContent = `Ed25519: ${state.wasmInfo.pinned_authority_key_id} (${pk.slice(0, 8)}…) · SLH-DSA: ${pqId}`;
  updateTrustPill();
  const filmHref = state.lang === "fr" ? LAUNCH_FILM_URLS.fr : LAUNCH_FILM_URLS.en;
  const heroFilm = el.heroFilmBtn();
  if (heroFilm) heroFilm.href = filmHref;
  const footerFilm = el.footerFilmLink();
  if (footerFilm) footerFilm.href = filmHref;
}

async function handleVerifyPortalClick() {
  try {
    setProgress(35, t("progressPortal"));
    await loadPortalTrustAnchors();
    setProgress(100, t("progressDone"));
    renderResult("portal", "trust_anchors", {
      info: state.wasmInfo,
      index: state.indexReport,
      registry: state.registryReport,
    });
  } catch (err) {
    setProgress(100, t("progressDone"));
    renderResult("portal", "trust_anchors", {
      ok: false,
      error: String(err),
      info: state.wasmInfo || {},
      index: state.indexReport || { ok: false },
      registry: state.registryReport || { ok: false },
    });
  }
}

async function handleSelectedFile(file) {
  if (!file) return;
  try {
    if (!state.wasmReady) {
      await init(WASM_BINARY_URL);
      await loadPortalTrustAnchors();
    }
    setProgress(15, t("progressReading", file.name));
    const isJson = file.name.toLowerCase().endsWith(".json");

    if (isJson) {
      const text = await file.text();
      setProgress(65, t("progressWasm"));
      const parsed = JSON.parse(verify_certificate_json(text, state.statusIndexJson, null));
      state.loadedCertificateJson = parsed.ok ? text : null;
      el.copyVerifyLinkBtn().textContent = t("copyVerifyLinkBtn");
      setProgress(100, t("progressDone"));
      renderResult("certificate", file.name, parsed);
    } else {
      const buf = new Uint8Array(await file.arrayBuffer());
      setProgress(65, t("progressWasm"));
      const parsed = JSON.parse(verify_audio_bytes(buf, state.statusIndexJson, null));
      if (parsed.ok && !parsed.has_veridaw_assertion && state.loadedCertificateJson) {
        const matched = JSON.parse(
          verify_audio_against_certificate_json(
            buf,
            state.loadedCertificateJson,
            state.statusIndexJson,
            null,
          ),
        );
        setProgress(100, t("progressDone"));
        renderResult("match", file.name, matched);
        return;
      }
      setProgress(100, t("progressDone"));
      renderResult("audio", file.name, parsed);
    }
  } catch (err) {
    setProgress(100, t("progressDone"));
    renderResult("audio", file.name, { ok: false, error: String(err) });
  }
}

function resolveCertPubkeyOverride(certJson) {
  try {
    const obj = JSON.parse(certJson);
    if (obj?.payload?.authority_key_id === DEMO_SHOWCASE_KEY_ID) {
      return { isDemo: true, expectedPk: DEMO_SHOWCASE_PUBLIC_KEY, indexJson: null };
    }
  } catch {
    // Let WASM report JSON syntax errors directly.
  }
  return { isDemo: false, expectedPk: null, indexJson: state.statusIndexJson };
}

async function handleLoadDemoCert() {
  try {
    if (!state.wasmReady) {
      await init(WASM_BINARY_URL);
      await loadPortalTrustAnchors();
    }
    setProgress(35, t("progressDemo"));
    const resp = await fetch("./data/demo_certificate.json", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} fetching demo_certificate.json`);
    const demoText = await resp.text();
    const parsed = JSON.parse(verify_certificate_json(demoText, null, DEMO_SHOWCASE_PUBLIC_KEY));
    state.loadedCertificateJson = parsed.ok ? demoText : null;
    el.copyVerifyLinkBtn().textContent = t("copyVerifyLinkBtn");
    setProgress(100, t("progressDone"));
    renderResult("demo", DEMO_SHOWCASE_KEY_ID, parsed);
  } catch (err) {
    setProgress(100, t("progressDone"));
    renderResult("demo", DEMO_SHOWCASE_KEY_ID, { ok: false, error: String(err) });
  }
}

async function handleMatchAudioAgainstCert(file) {
  if (!file || !state.loadedCertificateJson) return;
  try {
    setProgress(25, t("progressReading", file.name));
    const buf = new Uint8Array(await file.arrayBuffer());
    setProgress(70, t("progressWasm"));
    const { expectedPk, indexJson } = resolveCertPubkeyOverride(state.loadedCertificateJson);
    const matched = JSON.parse(
      verify_audio_against_certificate_json(
        buf,
        state.loadedCertificateJson,
        indexJson,
        expectedPk,
      ),
    );
    setProgress(100, t("progressDone"));
    renderResult("match", file.name, matched);
  } catch (err) {
    setProgress(100, t("progressDone"));
    renderResult("match", file.name, { ok: false, error: String(err) });
  }
}

function handleLoadIndexedCertId(certId) {
  const found = lookupIndexedEntryById(certId);
  if (!found) {
    state.loadedCertificateJson = null;
    renderResult("indexed", certId, { ok: false, error: `Certificate ${certId} not found in signed index.` });
    return;
  }
  const { pcmBlake3, entry } = found;
  const statusNorm = String(entry.status || "").toUpperCase();
  const isOk = statusNorm !== "REVOKED";
  const resultPayload = {
    ok: isOk,
    effective_status: entry.status,
    verification_mode: "Signed Index (#id)",
    pq_verified: Boolean(state.indexReport?.pq_verified),
    pq_algorithm: state.wasmInfo?.pq_algorithm || "SLH-DSA-SHA2-128s",
    revocation_index_sequence: state.indexReport?.index_sequence,
    pcm_audio_blake3: pcmBlake3,
    certificate: {
      payload: {
        certificate_id: entry.certificate_id,
        tier: entry.tier,
        score_total: entry.score_total,
        craft_designation: entry.craft_designation || null,
        updated_at_utc: entry.updated_at_utc,
        registry_version: entry.registry_version || null,
        pcm_blake3: pcmBlake3,
      },
    },
  };
  state.loadedCertificateJson = null;
  renderResult("indexed", entry.certificate_id, resultPayload);
}

function loadCertificateFromFragmentIfPresent() {
  const { v1, id } = parseHashState();
  if (v1) {
    try {
      const certJson = decodeBase64Url(v1);
      const { isDemo, expectedPk, indexJson } = resolveCertPubkeyOverride(certJson);
      const parsed = JSON.parse(verify_certificate_json(certJson, indexJson, expectedPk));
      state.loadedCertificateJson = parsed.ok ? certJson : null;
      renderResult(isDemo ? "demo" : "certificate", isDemo ? DEMO_SHOWCASE_KEY_ID : "URL #v1", parsed);
    } catch (err) {
      state.loadedCertificateJson = null;
      renderResult("certificate", "URL #v1", { ok: false, error: String(err) });
    }
    return;
  }
  if (id) {
    handleLoadIndexedCertId(id);
  }
}

function setStudioProgress(pct, label) {
  el.studioProgressWrap().hidden = false;
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  el.studioProgressBar().style.width = `${clamped}%`;
  el.studioProgressPercent().textContent = `${clamped} %`;
  el.studioProgressLabel().textContent = label;
  el.studioProgressTrack().setAttribute("aria-valuenow", String(clamped));
}

function stripRootFolderSegment(file) {
  const raw = (file.resolvedRelativePath || file.webkitRelativePath || file.name || "").replace(/\\/g, "/");
  const idx = raw.indexOf("/");
  if (idx === -1) {
    return { folderName: "", relPath: raw };
  }
  return {
    folderName: raw.slice(0, idx),
    relPath: raw.slice(idx + 1),
  };
}

function yieldToUi() {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

function renderStudioPreflight(rep) {
  state.studioPreflight = rep;
  el.studioPreflightBox().hidden = false;
  const grid = el.studioPreflightGrid();
  grid.textContent = "";

  const summaryMsg =
    state.lang === "fr"
      ? rep.musician_summary_fr || rep.message_fr
      : rep.musician_summary_en || rep.message_en;
  el.studioPreflightMsg().textContent = summaryMsg;

  const adviceWrap = el.studioTrackAdviceWrap();
  const adviceList = el.studioTrackAdviceList();
  const stepsList = el.studioStepsList();
  adviceList.textContent = "";
  stepsList.textContent = "";
  adviceWrap.hidden = true;

  if (!rep.ok) return;

  addMetric(grid, "Ableton Live", rep.host_version || "—");
  addMetric(grid, t("studioTracksLbl"), `${rep.active_midi_tracks} MIDI / ${rep.active_audio_tracks} Audio`);
  const folderBackupCount = state.studioFolderMode ? state.studioFolderBackups.length : rep.backup_count || 0;
  addMetric(grid, t("studioBackupsLbl"), `${folderBackupCount}`);
  if (Array.isArray(rep.required_sample_paths)) {
    let matchedCount = 0;
    for (const rp of rep.required_sample_paths) {
      if (state.studioFolderFilesByLower.has(String(rp).toLowerCase())) {
        matchedCount += 1;
      }
    }
    addMetric(grid, t("studioMatchedSamplesLbl"), `${matchedCount} / ${rep.required_sample_paths.length}`);
  }
  if (rep.detected_stems_count > 0) {
    addMetric(grid, t("studioStemsLbl"), String(rep.detected_stems_count));
  }
  if (rep.unfrozen_midi_tracks_estimate != null) {
    addMetric(grid, t("studioUnfrozenLbl"), String(rep.unfrozen_midi_tracks_estimate));
  }

  const tracksToFreeze = Array.isArray(rep.tracks_to_freeze) ? rep.tracks_to_freeze : [];
  const steps = state.lang === "fr" ? rep.musician_steps_fr : rep.musician_steps_en;

  if (rep.readiness === "FREEZE_RECOMMENDED" && (tracksToFreeze.length > 0 || (Array.isArray(steps) && steps.length > 0))) {
    adviceWrap.hidden = false;
    el.studioTrackAdviceTitle().textContent = t("studioAdviceTitle");
    for (const item of tracksToFreeze) {
      const card = document.createElement("div");
      card.className = "track-advice-item";
      card.setAttribute("data-reason", item.reason || "unfrozen_midi_synth");

      const nameEl = document.createElement("span");
      nameEl.className = "track-advice-name";
      const badgeTxt =
        item.reason === "internal_sequencer_no_clips"
          ? t("studioAdviceSeqBadge")
          : t("studioAdviceSynthBadge");
      nameEl.textContent = `${item.track_name} · ${badgeTxt}`;

      const tipEl = document.createElement("span");
      tipEl.className = "track-advice-tip";
      tipEl.textContent = state.lang === "fr" ? item.tip_fr : item.tip_en;

      card.append(nameEl, tipEl);
      adviceList.appendChild(card);
    }
    if (Array.isArray(steps)) {
      for (const st of steps) {
        const li = document.createElement("li");
        li.textContent = st;
        stepsList.appendChild(li);
      }
    }
  }
}

function renderStudioAuditResult(rep) {
  state.studioAuditReport = rep;
  el.studioResultBox().hidden = false;
  const grid = el.studioMetricsGrid();
  grid.textContent = "";
  const expertGrid = el.studioExpertMetricsGrid();
  if (expertGrid) expertGrid.textContent = "";
  const badge = el.studioStatusBadge();
  if (!rep.ok) {
    badge.textContent = "ERROR";
    badge.setAttribute("data-tone", "danger");
    el.studioResultHeadline().textContent = t("errorHeadline");
    addMetric(grid, "Error", rep.error || "Audit failed");
    el.studioRawDigestJson().textContent = JSON.stringify(rep, null, 2);
    el.downloadDigestBtn().disabled = true;
    return;
  }
  const s = rep.summary;
  const histC = Number(s.historical_class_c_count ?? 0);
  const compCount = Number(s.class_b_comp_count ?? 0);
  const histComp = Number(s.historical_class_b_comp_count ?? 0);
  const craftPred = resolveCraftDesignation({
    craft_designation: s.predicted_craft_designation,
    has_class_b_assist_mention: s.class_b_count > 0,
  });
  const hasVetoAlert = s.class_c_count > 0 || histC > 0 || craftPred === "AUTONOMOUS_AI_REJECTED";
  badge.textContent = hasVetoAlert ? t("badgeModifiedRejected") : t("studioSimpleReadyBadge");
  badge.setAttribute("data-tone", hasVetoAlert ? "danger" : compCount > 0 ? "warn" : "valid");
  el.studioResultHeadline().textContent = t("studioAuditDone");
  addMetric(grid, t("studioCraftLbl"), formatCraftLabel(craftPred));
  const profLbl =
    s.predicted_profile === "STRUCTURAL_DAW_ZERO_FRICTION"
      ? t("profileStructuralLabel")
      : s.predicted_profile === "master_tap_witness"
        ? t("profileTapWitnessLabel")
        : s.predicted_profile === "STEMS_OR_FROZEN_GOLD"
          ? t("profileStemsOrFrozenLabel")
          : t("profileStandardLabel");
  addMetric(grid, t("studioProfileLbl"), profLbl);
  addMetric(grid, t("studioSimpleNextTitle"), t("studioSimpleNextValue"));

  const targetExpert = expertGrid || grid;
  addMetric(targetExpert, t("studioRGlobalLbl"), `${Math.round(Number(s.r_global_correlation) * 100)} % (${Number(s.r_global_correlation).toFixed(3)})`);
  if (s.tap_r_global != null) {
    addMetric(targetExpert, t("studioTapLbl"), `${Math.round(Number(s.tap_r_global) * 100)} % (${Number(s.tap_r_global).toFixed(3)})`);
  }
  if (s.log_rms_r_global != null) {
    addMetric(targetExpert, t("studioLogRmsLbl"), `${Math.round(Number(s.log_rms_r_global) * 100)} % (${Number(s.log_rms_r_global).toFixed(3)})`);
  }
  if (s.midi_onset_correlation != null) {
    addMetric(targetExpert, t("studioOnsetLbl"), `${Math.round(Number(s.midi_onset_correlation) * 100)} % (${Number(s.midi_onset_correlation).toFixed(3)})`);
  }
  if (s.exported_stems_count > 0) {
    addMetric(targetExpert, t("studioStemsLbl"), String(s.exported_stems_count));
  }
  addMetric(targetExpert, t("studioBackupsLbl"), `${s.backup_snapshot_count ?? 0}`);
  addMetric(
    targetExpert,
    t("studioMatchedSamplesLbl"),
    `${s.matched_local_samples ?? 0} / ${s.total_local_samples ?? 0}`,
  );
  addMetric(
    targetExpert,
    t("studioRatiosLbl"),
    `${Math.round((s.freeze_energy_ratio ?? 0) * 100)}% Freeze / ${Math.round((s.recorded_energy_ratio ?? 0) * 100)}% Rec`,
  );
  addMetric(
    targetExpert,
    t("studioPluginsLbl"),
    `${s.active_plugins_evaluated - (s.unclassified_plugin_count ?? 0)} / ${s.active_plugins_evaluated}`,
  );
  addMetric(
    targetExpert,
    t("studioCompAssistLbl"),
    compCount > 0 ? `${compCount} (${Math.round(Number(s.class_b_comp_track_ratio_bp ?? 0) / 100)}%)` : "0",
  );
  if (histC > 0 || histComp > 0) {
    addMetric(
      targetExpert,
      t("studioHistAlertLbl"),
      `${histC} ClassC / ${histComp} ClassBComp`,
    );
  }
  addMetric(targetExpert, t("lblPcmHash"), s.pcm_audio_blake3);
  if (s.reproducible_core_blake3) {
    addMetric(targetExpert, t("studioReproHashLbl"), s.reproducible_core_blake3);
  }
  const prettyDigest = JSON.stringify(rep.digest, null, 2);
  state.studioDigestJson = prettyDigest;
  el.studioRawDigestJson().textContent = prettyDigest;
  el.downloadDigestBtn().disabled = false;
}

function applyActiveZone3OverridesToPreflight(pf) {
  if (!pf || !pf.ok) return pf;
  const activeStemsCount =
    state.studioManualStems.length > 0 ? state.studioManualStems.length : state.studioFolderStems.length;
  if (activeStemsCount >= 2) {
    pf.detected_stems_count = activeStemsCount;
    pf.readiness = "READY_STEMS_GOLD";
    pf.musician_summary_fr = I18N.fr.studioStemsReadyMsg(activeStemsCount);
    pf.musician_summary_en = I18N.en.studioStemsReadyMsg(activeStemsCount);
  } else if (state.studioTapJson) {
    pf.tap_witness_detected = true;
    pf.readiness = "READY_TAP_GOLD";
    pf.musician_summary_fr = I18N.fr.studioTapReadyMsg;
    pf.musician_summary_en = I18N.en.studioTapReadyMsg;
  }
  return pf;
}

async function runFolderPreflight(alsEntry) {
  state.studioAlsName = alsEntry.relPath;
  state.studioAlsMtimeSec = alsEntry.file.lastModified ? Math.floor(alsEntry.file.lastModified / 1000) : 0;
  el.studioFolderLabel().textContent = `✓ ${state.studioFolderName || "Folder"} (${alsEntry.relPath})`;
  setStudioProgress(35, t("studioRunningPreflight"));
  state.studioAlsBytes = new Uint8Array(await alsEntry.file.arrayBuffer());
  const session = new BrowserProjectSession();
  try {
    const pf = JSON.parse(session.set_main_als(state.studioAlsBytes, state.studioAlsMtimeSec));
    pf.backup_count = state.studioFolderBackups.length;
    applyActiveZone3OverridesToPreflight(pf);
    renderStudioPreflight(pf);
  } finally {
    session.free();
  }
  setStudioProgress(100, t("progressDone"));
}

async function readFileEntryTree(entry, prefix) {
  if (entry.isFile) {
    return new Promise((resolve) => {
      entry.file(
        (file) => {
          const path = prefix ? `${prefix}/${file.name}` : file.name;
          Object.defineProperty(file, "resolvedRelativePath", { value: path, configurable: true });
          resolve([file]);
        },
        () => resolve([]),
      );
    });
  }
  if (entry.isDirectory) {
    const reader = entry.createReader();
    const entries = await new Promise((resolve) => {
      const acc = [];
      const next = () => {
        reader.readEntries(
          (batch) => {
            if (!batch || batch.length === 0) {
              resolve(acc);
            } else {
              acc.push(...batch);
              next();
            }
          },
          () => resolve(acc),
        );
      };
      next();
    });
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const out = [];
    for (const child of entries) {
      const childFiles = await readFileEntryTree(child, nextPrefix);
      out.push(...childFiles);
    }
    return out;
  }
  return [];
}

async function collectDroppedFiles(dataTransfer) {
  const items = dataTransfer?.items ? Array.from(dataTransfer.items) : [];
  if (items.length > 0 && typeof items[0].webkitGetAsEntry === "function") {
    const collected = [];
    for (const item of items) {
      const entry = item.webkitGetAsEntry();
      if (entry) {
        collected.push(...(await readFileEntryTree(entry, "")));
      }
    }
    if (collected.length > 0) return collected;
  }
  return Array.from(dataTransfer?.files || []);
}

async function handleStudioStemsOrTapSelected(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;

  const pickedStems = [];
  let pickedTapFile = null;
  for (const file of files) {
    const lower = (file.resolvedRelativePath || file.webkitRelativePath || file.name || "").toLowerCase();
    const baseName = lower.split("/").pop() || lower;
    if (baseName.endsWith(".vdawtap") && file.size <= 64 * 1024 && !pickedTapFile) {
      pickedTapFile = file;
    } else if (
      /\.(wav|flac|aiff|aif)$/i.test(baseName) &&
      !baseName.includes("master") &&
      file.size <= 256 * 1024 * 1024
    ) {
      const { folderName, relPath } = stripRootFolderSegment(file);
      const normRel = relPath ? `stems/${relPath.split("/").pop()}` : `stems/${file.name}`;
      pickedStems.push({ relPath: normRel, label: folderName || file.name, file });
    }
  }

  pickedStems.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  if (pickedStems.length > 0) {
    state.studioManualStems = pickedStems.slice(0, 64);
  }
  if (pickedTapFile) {
    state.studioTapJson = await pickedTapFile.text();
    state.studioTapName = pickedTapFile.name;
  }

  const labelParts = [];
  if (state.studioManualStems.length > 0) {
    labelParts.push(`✓ ${state.studioManualStems.length} stems`);
  }
  if (state.studioTapName) {
    labelParts.push(`✓ ${state.studioTapName}`);
  }
  if (labelParts.length > 0) {
    el.studioStemsLabel().textContent = labelParts.join(" · ");
    el.studioStemsClearBtn().hidden = false;
  }
  if (state.studioPreflight && state.studioPreflight.ok) {
    const updated = applyActiveZone3OverridesToPreflight({ ...state.studioPreflight });
    renderStudioPreflight(updated);
  }
}

function clearManualStemsAndTap() {
  state.studioManualStems = [];
  state.studioTapJson = null;
  state.studioTapName = null;
  el.studioStemsLabel().textContent = t("studioStemsPick");
  el.studioStemsClearBtn().hidden = true;
  if (state.studioAlsBytes && state.studioPreflight && state.studioPreflight.ok) {
    const pf = JSON.parse(preflight_ableton_als_bytes(state.studioAlsBytes));
    pf.backup_count = state.studioFolderBackups.length;
    applyActiveZone3OverridesToPreflight(pf);
    renderStudioPreflight(pf);
  }
}

async function handleStudioFolderSelected(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;
  if (!state.wasmReady) {
    await init(WASM_BINARY_URL);
    await loadPortalTrustAnchors();
  }

  const rootAls = [];
  const backups = [];
  const amxds = [];
  const stems = [];
  let folderTapFile = null;
  const byLower = new Map();
  let folderName = "";

  for (const file of files) {
    const { folderName: topName, relPath } = stripRootFolderSegment(file);
    if (!folderName && topName) folderName = topName;
    if (!relPath) continue;
    const lower = relPath.toLowerCase();
    byLower.set(lower, { relPath, file });
    if (!lower.includes("/") && lower.endsWith(".als")) {
      rootAls.push({ relPath, file });
    } else if (lower.startsWith("backup/") && lower.endsWith(".als")) {
      backups.push({ relPath, file });
    } else if (lower.endsWith(".amxd") && file.size <= 16 * 1024 * 1024) {
      amxds.push({ relPath, file });
    } else if (!lower.includes("/") && lower.endsWith(".vdawtap") && file.size <= 64 * 1024 && !folderTapFile) {
      folderTapFile = file;
    } else if (
      (lower.startsWith("stems/") ||
        lower.startsWith("exported_stems/") ||
        lower.startsWith("individual_tracks/") ||
        lower.startsWith("bounces/") ||
        lower.startsWith("stems_for_veridaw/")) &&
      /\.(wav|flac|aiff|aif)$/i.test(lower) &&
      !lower.includes("master") &&
      file.size <= 256 * 1024 * 1024
    ) {
      stems.push({ relPath, file });
    }
  }
  if (folderTapFile && !state.studioTapJson) {
    state.studioTapJson = await folderTapFile.text();
    state.studioTapName = folderTapFile.name;
    el.studioStemsLabel().textContent = `✓ ${folderTapFile.name}`;
    el.studioStemsClearBtn().hidden = false;
  }

  if (rootAls.length === 0) {
    state.studioFolderMode = false;
    state.studioFolderStems = [];
    el.studioAlsSelectWrap().hidden = true;
    renderStudioPreflight({
      ok: false,
      message_fr: I18N.fr.studioNoAlsInFolder,
      message_en: I18N.en.studioNoAlsInFolder,
    });
    return;
  }

  rootAls.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  backups.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  stems.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));

  state.studioFolderMode = true;
  state.studioFolderName = folderName || "Ableton Project";
  state.studioFolderRootAls = rootAls;
  state.studioFolderBackups = backups;
  state.studioFolderAmxds = amxds;
  state.studioFolderStems = stems.slice(0, 64);
  state.studioFolderFilesByLower = byLower;

  const selectEl = el.studioAlsSelect();
  selectEl.textContent = "";
  for (let i = 0; i < rootAls.length; i += 1) {
    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = rootAls[i].relPath;
    selectEl.appendChild(opt);
  }
  el.studioAlsSelectWrap().hidden = rootAls.length <= 1;

  await runFolderPreflight(rootAls[0]);
}

async function handleStudioAlsSelected(file) {
  if (!file) return;
  if (!state.wasmReady) {
    await init(WASM_BINARY_URL);
    await loadPortalTrustAnchors();
  }
  state.studioFolderMode = false;
  state.studioFolderName = null;
  state.studioFolderRootAls = [];
  state.studioFolderBackups = [];
  state.studioFolderAmxds = [];
  state.studioFolderStems = [];
  state.studioFolderFilesByLower = new Map();
  el.studioAlsSelectWrap().hidden = true;
  state.studioAlsName = file.name;
  state.studioAlsMtimeSec = file.lastModified ? Math.floor(file.lastModified / 1000) : 0;
  el.studioFolderLabel().textContent = `✓ ${file.name}`;
  setStudioProgress(35, t("studioRunningPreflight"));
  state.studioAlsBytes = new Uint8Array(await file.arrayBuffer());
  const pf = JSON.parse(preflight_ableton_als_bytes(state.studioAlsBytes));
  applyActiveZone3OverridesToPreflight(pf);
  renderStudioPreflight(pf);
  setStudioProgress(100, t("progressDone"));
}

async function handleStudioMasterSelected(file) {
  if (!file) return;
  state.studioMasterName = file.name;
  el.studioMasterLabel().textContent = `✓ ${file.name}`;
  state.studioMasterBytes = new Uint8Array(await file.arrayBuffer());
}

async function handleRunStudioAudit() {
  if (!state.studioAlsBytes || !state.studioMasterBytes) {
    renderStudioAuditResult({ ok: false, error: t("studioNeedBoth") });
    return;
  }
  try {
    if (!state.wasmReady) {
      await init(WASM_BINARY_URL);
      await loadPortalTrustAnchors();
    }
    const tsSec = Math.floor(Date.now() / 1000);

    const activeStems =
      state.studioManualStems.length >= 2 ? state.studioManualStems : state.studioFolderStems;

    if (state.studioFolderMode || activeStems.length > 0 || state.studioTapJson) {
      const session = new BrowserProjectSession();
      try {
        setStudioProgress(8, t("studioRunningPreflight"));
        const pf = JSON.parse(session.set_main_als(state.studioAlsBytes, state.studioAlsMtimeSec));
        if (!pf.ok) {
          throw new Error(pf.error || "Invalid .als project");
        }

        if (state.studioFolderMode) {
          const backups =
            state.studioFolderBackups.length > 256
              ? state.studioFolderBackups.slice(-256)
              : state.studioFolderBackups;
          if (state.studioFolderBackups.length > 256) {
            el.studioPreflightMsg().textContent = t("studioBackupsTruncated", state.studioFolderBackups.length);
          }
          for (let i = 0; i < backups.length; i += 1) {
            const pct = 10 + Math.round(((i + 1) / Math.max(1, backups.length)) * 22);
            setStudioProgress(pct, t("studioReadingBackups", i + 1, backups.length));
            const b = backups[i];
            const bMtime = b.file.lastModified ? Math.floor(b.file.lastModified / 1000) : 0;
            const bBytes = new Uint8Array(await b.file.arrayBuffer());
            session.add_backup_als(b.relPath, bBytes, bMtime);
            await yieldToUi();
          }

          for (const amxd of state.studioFolderAmxds) {
            const amxdBytes = new Uint8Array(await amxd.file.arrayBuffer());
            session.add_amxd_file(amxd.relPath, amxdBytes);
          }

          const reqPaths = Array.isArray(pf.required_sample_paths) ? pf.required_sample_paths : [];
          const matchedEntries = [];
          for (const rp of reqPaths) {
            const found = state.studioFolderFilesByLower.get(String(rp).toLowerCase());
            if (found) matchedEntries.push({ canonRel: String(rp), file: found.file });
          }

          for (let i = 0; i < matchedEntries.length; i += 1) {
            const pct = 34 + Math.round(((i + 1) / Math.max(1, matchedEntries.length)) * 36);
            setStudioProgress(pct, t("studioReadingSamples", i + 1, matchedEntries.length));
            const item = matchedEntries[i];
            const rawSample = new Uint8Array(await item.file.arrayBuffer());
            session.add_sample_file(item.canonRel, rawSample);
            await yieldToUi();
          }
        }

        if (activeStems.length >= 2) {
          for (let i = 0; i < activeStems.length; i += 1) {
            const pct = 70 + Math.round(((i + 1) / activeStems.length) * 14);
            setStudioProgress(pct, t("studioReadingStems", i + 1, activeStems.length));
            const st = activeStems[i];
            const rawStem = new Uint8Array(await st.file.arrayBuffer());
            session.add_stem_file(st.relPath, rawStem);
            await yieldToUi();
          }
        }

        if (state.studioTapJson) {
          const tapAck = JSON.parse(session.set_tap_witness_json(state.studioTapJson));
          if (!tapAck.ok) {
            throw new Error(tapAck.error || "Invalid .vdawtap witness");
          }
        }

        setStudioProgress(85, t("studioRunningAudit"));
        await yieldToUi();
        const out = JSON.parse(
          session.finalize_audit_json(state.studioMasterBytes, state.registryBytes, tsSec),
        );
        setStudioProgress(100, t("progressDone"));
        renderStudioAuditResult(out);
      } finally {
        session.free();
      }
      return;
    }

    setStudioProgress(40, t("studioRunningAudit"));
    const out = JSON.parse(
      audit_ableton_browser_json(state.studioAlsBytes, state.studioMasterBytes, state.registryBytes, tsSec),
    );
    setStudioProgress(100, t("progressDone"));
    renderStudioAuditResult(out);
  } catch (err) {
    setStudioProgress(100, t("progressDone"));
    renderStudioAuditResult({ ok: false, error: String(err) });
  }
}

function wireDropTarget(dropEl, inputEl, onFile) {
  dropEl.addEventListener("click", () => inputEl.click());
  dropEl.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      inputEl.click();
    }
  });
  dropEl.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    dropEl.classList.add("is-dragover");
  });
  dropEl.addEventListener("dragleave", () => dropEl.classList.remove("is-dragover"));
  dropEl.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dropEl.classList.remove("is-dragover");
    const file = ev.dataTransfer?.files?.[0];
    if (file) void onFile(file);
  });
  inputEl.addEventListener("change", (ev) => {
    const file = ev.target.files?.[0];
    if (file) void onFile(file);
    ev.target.value = "";
  });
}

async function bootstrap() {
  setLanguage(state.lang, false);
  setActiveTab("verify");

  el.tabVerify().addEventListener("click", () => setActiveTab("verify"));
  el.tabStudio().addEventListener("click", () => setActiveTab("studio"));
  el.langSelect().addEventListener("change", (ev) => setLanguage(ev.target.value));
  window.addEventListener("hashchange", () => {
    const next = parseHashState();
    if (next.hasExplicitLang && next.lang !== state.lang) setLanguage(next.lang, false);
    if ((next.v1 || next.id) && state.wasmReady) loadCertificateFromFragmentIfPresent();
  });

  el.pickFileBtn().addEventListener("click", () => el.fileInput().click());
  el.loadDemoCertBtn().addEventListener("click", () => {
    void handleLoadDemoCert();
  });
  el.verifyPortalBtn().addEventListener("click", () => {
    void handleVerifyPortalClick();
  });
  el.matchAudioCertBtn().addEventListener("click", () => el.matchAudioInput().click());
  el.matchAudioInput().addEventListener("change", (ev) => {
    const file = ev.target.files?.[0];
    if (file) void handleMatchAudioAgainstCert(file);
    ev.target.value = "";
  });
  el.copyVerifyLinkBtn().addEventListener("click", async () => {
    if (!state.loadedCertificateJson) return;
    let frag = `#${state.lang}&v1=${encodeBase64Url(compactCertJsonForUrl(state.loadedCertificateJson))}`;
    if (state.activeCollectorMeta && state.activeCollectorMeta.verifyUrl.includes("#id=")) {
      frag = `#${state.lang}&id=${encodeURIComponent(state.activeCollectorMeta.certificateId)}`;
    }
    const url = `${window.location.origin}${window.location.pathname}${frag}`;
    try {
      await navigator.clipboard.writeText(url);
      el.copyVerifyLinkBtn().textContent = t("copiedVerifyLinkBtn");
    } catch {
      window.history.replaceState(null, "", frag);
      el.copyVerifyLinkBtn().textContent = t("copiedVerifyLinkBtn");
    }
  });
  el.downloadCollectorCardBtn().addEventListener("click", () => {
    const meta = state.activeCollectorMeta;
    if (!meta) return;
    void (async () => {
      const svg = buildCollectorCardSvg(meta);
      const pngUrl = await renderSvgToPngDataUrl(svg, 1080, 1080);
      const safeId = meta.certificateId.replace(/[^A-Za-z0-9_-]/g, "_");
      triggerDownload(pngUrl, `VeriDAW_${meta.tier}_${safeId}_Card.png`);
    })();
  });
  el.downloadStickerBtn().addEventListener("click", () => {
    const meta = state.activeCollectorMeta;
    if (!meta) return;
    void (async () => {
      const svg = buildDiscStickerSvg(meta);
      const pngUrl = await renderSvgToPngDataUrl(svg, 1024, 1024);
      const safeId = meta.certificateId.replace(/[^A-Za-z0-9_-]/g, "_");
      triggerDownload(pngUrl, `VeriDAW_${meta.tier}_${safeId}_Sticker.png`);
    })();
  });
  el.copyWebBadgeBtn().addEventListener("click", async () => {
    const meta = state.activeCollectorMeta;
    if (!meta) return;
    const htmlBadge = `<a href="${meta.verifyUrl}" target="_blank" rel="noopener noreferrer">VeriDAW Certified ${meta.tier} (${meta.scoreTotal}/100) · ${meta.certificateId}</a>`;
    try {
      await navigator.clipboard.writeText(htmlBadge);
      el.copyWebBadgeBtn().textContent = t("copiedWebBadgeBtn");
    } catch {
      el.copyWebBadgeBtn().textContent = t("copiedWebBadgeBtn");
    }
  });
  el.downloadWebBadgeSvgBtn().addEventListener("click", () => {
    const meta = state.activeCollectorMeta;
    if (!meta) return;
    const svg = buildWebBadgeSvg(meta);
    const safeId = meta.certificateId.replace(/[^A-Za-z0-9_-]/g, "_");
    triggerDownload(svgToDataUri(svg), `VeriDAW_${meta.tier}_${safeId}_Badge.svg`);
  });
  el.fileInput().addEventListener("change", (ev) => {
    const file = ev.target.files?.[0];
    if (file) void handleSelectedFile(file);
    ev.target.value = "";
  });

  const mainDrop = el.dropzone();
  mainDrop.addEventListener("click", () => el.fileInput().click());
  mainDrop.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      el.fileInput().click();
    }
  });
  mainDrop.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    mainDrop.classList.add("is-dragover");
  });
  mainDrop.addEventListener("dragleave", () => mainDrop.classList.remove("is-dragover"));
  mainDrop.addEventListener("drop", (ev) => {
    ev.preventDefault();
    mainDrop.classList.remove("is-dragover");
    void (async () => {
      const dropped = await collectDroppedFiles(ev.dataTransfer);
      if (dropped.length === 0) return;
      const hasFolder = dropped.some((f) => f.resolvedRelativePath?.includes("/"));
      const hasAls = dropped.some((f) => f.name.toLowerCase().endsWith(".als"));
      if (hasFolder) {
        setActiveTab("studio");
        await handleStudioFolderSelected(dropped);
      } else if (dropped.length === 1 && hasAls) {
        setActiveTab("studio");
        await handleStudioAlsSelected(dropped[0]);
      } else {
        await handleSelectedFile(dropped[0]);
      }
    })();
  });
  el.studioFolderDrop().addEventListener("click", () => el.studioFolderInput().click());
  el.studioFolderDrop().addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      el.studioFolderInput().click();
    }
  });
  el.studioFolderDrop().addEventListener("dragover", (ev) => {
    ev.preventDefault();
    el.studioFolderDrop().classList.add("is-dragover");
  });
  el.studioFolderDrop().addEventListener("dragleave", () => el.studioFolderDrop().classList.remove("is-dragover"));
  el.studioFolderDrop().addEventListener("drop", (ev) => {
    ev.preventDefault();
    el.studioFolderDrop().classList.remove("is-dragover");
    void (async () => {
      const dropped = await collectDroppedFiles(ev.dataTransfer);
      if (dropped.length === 1 && !dropped[0].resolvedRelativePath?.includes("/") && dropped[0].name.toLowerCase().endsWith(".als")) {
        await handleStudioAlsSelected(dropped[0]);
      } else if (dropped.length > 0) {
        await handleStudioFolderSelected(dropped);
      }
    })();
  });
  el.studioFolderInput().addEventListener("change", (ev) => {
    const fl = ev.target.files;
    if (fl && fl.length > 0) void handleStudioFolderSelected(fl);
    ev.target.value = "";
  });
  el.studioAlsSelect().addEventListener("change", (ev) => {
    const idx = Number(ev.target.value);
    const chosen = state.studioFolderRootAls[idx];
    if (chosen) void runFolderPreflight(chosen);
  });
  el.studioSingleAlsBtn().addEventListener("click", () => el.studioAlsInput().click());
  el.studioAlsInput().addEventListener("change", (ev) => {
    const file = ev.target.files?.[0];
    if (file) void handleStudioAlsSelected(file);
    ev.target.value = "";
  });
  wireDropTarget(el.studioMasterDrop(), el.studioMasterInput(), handleStudioMasterSelected);

  el.studioStemsDrop().addEventListener("click", () => el.studioStemsInput().click());
  el.studioStemsDrop().addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      el.studioStemsInput().click();
    }
  });
  el.studioStemsDrop().addEventListener("dragover", (ev) => {
    ev.preventDefault();
    el.studioStemsDrop().classList.add("is-dragover");
  });
  el.studioStemsDrop().addEventListener("dragleave", () => el.studioStemsDrop().classList.remove("is-dragover"));
  el.studioStemsDrop().addEventListener("drop", (ev) => {
    ev.preventDefault();
    el.studioStemsDrop().classList.remove("is-dragover");
    void (async () => {
      const dropped = await collectDroppedFiles(ev.dataTransfer);
      if (dropped.length > 0) await handleStudioStemsOrTapSelected(dropped);
    })();
  });
  el.studioStemsInput().addEventListener("change", (ev) => {
    const fl = ev.target.files;
    if (fl && fl.length > 0) void handleStudioStemsOrTapSelected(fl);
    ev.target.value = "";
  });
  el.studioStemsMultiFilesBtn().addEventListener("click", () => el.studioStemsFilesInput().click());
  el.studioStemsFilesInput().addEventListener("change", (ev) => {
    const fl = ev.target.files;
    if (fl && fl.length > 0) void handleStudioStemsOrTapSelected(fl);
    ev.target.value = "";
  });
  el.studioStemsClearBtn().addEventListener("click", () => clearManualStemsAndTap());

  el.runStudioAuditBtn().addEventListener("click", () => {
    void handleRunStudioAudit();
  });
  el.downloadDigestBtn().addEventListener("click", () => {
    if (!state.studioDigestJson) return;
    const blob = new Blob([state.studioDigestJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "veridaw_forensic_digest.json";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });

  try {
    await init(WASM_BINARY_URL);
    await loadPortalTrustAnchors();
    loadCertificateFromFragmentIfPresent();
  } catch (err) {
    state.wasmReady = false;
    updateTrustPill();
  const filmHref = state.lang === "fr" ? LAUNCH_FILM_URLS.fr : LAUNCH_FILM_URLS.en;
  const heroFilm = el.heroFilmBtn();
  if (heroFilm) heroFilm.href = filmHref;
  const footerFilm = el.footerFilmLink();
  if (footerFilm) footerFilm.href = filmHref;
    el.resultCard().hidden = false;
    renderResult("portal", "bootstrap", {
      ok: false,
      error: String(err),
      info: {},
      index: { ok: false },
      registry: { ok: false },
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  void bootstrap();
});
