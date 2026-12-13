/**
 * VeriDAW Collector Seal Engine (100% Offline, Pure Vector SVG + Canvas PNG Export).
 * Includes zero-dependency ISO 18004 QR Code encoder (Versions 1-8, Byte mode, ECC M)
 * and Swiss-Horology Master Disc artwork for GOLD / SILVER / BRONZE certifications.
 */

const LOGO_LEFT_ARM_D = "M 12.00 18.00 L 36.57 18.00 L 56.78 54.53 L 44.49 76.74 Z";
const LOGO_RIGHT_ARM_D = "M 91.43 18.00 L 116.00 18.00 L 83.51 76.74 L 71.22 54.53 Z";
const LOGO_KEYSTONE_D = "M 64.00 58.00 L 78.94 85.00 L 64.00 112.00 L 49.06 85.00 Z";

const TIER_PALETTES = {
  GOLD: {
    name: "GOLD",
    titleFrEn: "OR · GOLD",
    light: "#FFF3BF",
    mid: "#F5B742",
    deep: "#9E630B",
    sheen: "#FDE68A",
    discBg1: "#1D180F",
    discBg2: "#0E0D0B",
    groove: "#F5C451",
    badgeText: "#161208",
    keystone: "#FF6A3D",
    ringAccent: "#F7CA63",
  },
  SILVER: {
    name: "SILVER",
    titleFrEn: "ARGENT · SILVER",
    light: "#FFFFFF",
    mid: "#C9D3E0",
    deep: "#6D798B",
    sheen: "#E8EFF7",
    discBg1: "#171A20",
    discBg2: "#0D0E12",
    groove: "#CBD5E1",
    badgeText: "#101318",
    keystone: "#FF6A3D",
    ringAccent: "#D8E1EC",
  },
  BRONZE: {
    name: "BRONZE",
    titleFrEn: "BRONZE",
    light: "#FFE0C7",
    mid: "#D9844E",
    deep: "#7A3B16",
    sheen: "#F4B88E",
    discBg1: "#1C1410",
    discBg2: "#0F0C0B",
    groove: "#E0925E",
    badgeText: "#190E08",
    keystone: "#FF6A3D",
    ringAccent: "#E39765",
  },
};

// ---------------------------------------------------------------------------
// Zero-dependency ISO 18004 QR Code Encoder (Versions 1..8, Byte mode, ECC M)
// ---------------------------------------------------------------------------
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j += 1) {
      res[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return res;
}

// Versions 1..8 at ECC Level M: [totalDataBytes, ecPerBlock, g1Count, g1Data, g2Count, g2Data, alignCoords]
const QR_M_SPECS = [
  null,
  { totalData: 16, ec: 10, g1: 1, d1: 16, g2: 0, d2: 0, align: [] },
  { totalData: 28, ec: 16, g1: 1, d1: 28, g2: 0, d2: 0, align: [6, 18] },
  { totalData: 44, ec: 26, g1: 1, d1: 44, g2: 0, d2: 0, align: [6, 22] },
  { totalData: 64, ec: 18, g1: 2, d1: 32, g2: 0, d2: 0, align: [6, 26] },
  { totalData: 86, ec: 24, g1: 2, d1: 43, g2: 0, d2: 0, align: [6, 30] },
  { totalData: 108, ec: 16, g1: 4, d1: 27, g2: 0, d2: 0, align: [6, 34] },
  { totalData: 124, ec: 18, g1: 4, d1: 31, g2: 0, d2: 0, align: [6, 22, 38] },
  { totalData: 154, ec: 22, g1: 2, d1: 38, g2: 2, d2: 39, align: [6, 24, 42] },
];

const QR_VERSION_BITS = {
  7: 0x07c94,
  8: 0x085bc,
};

function computeFormatBitsM(maskId) {
  // ECC Level M indicator = 00
  const data = maskId & 0x7;
  let rem = data << 10;
  for (let i = 4; i >= 0; i -= 1) {
    if ((rem >> (i + 10)) & 1) rem ^= 0x537 << i;
  }
  return ((data << 10) | rem) ^ 0x5412;
}

export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || "https://veridaw.org/"));
  let version = 0;
  for (let v = 1; v < QR_M_SPECS.length; v += 1) {
    if (bytes.length <= QR_M_SPECS[v].totalData - 2) {
      version = v;
      break;
    }
  }
  if (!version) {
    throw new Error(`QR payload too long (${bytes.length} bytes > 152)`);
  }
  const spec = QR_M_SPECS[version];
  const size = version * 4 + 17;

  // Build data bit stream: mode=0100 (4 bits) + len (8 bits) + payload + terminator + pad bytes
  const bitBuf = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) bitBuf.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = spec.totalData * 8;
  const term = Math.min(4, maxBits - bitBuf.length);
  pushBits(0, term);
  while (bitBuf.length % 8 !== 0) bitBuf.push(0);
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (bitBuf.length < maxBits) {
    pushBits(padBytes[padIdx % 2], 8);
    padIdx += 1;
  }

  const dataBytes = new Uint8Array(spec.totalData);
  for (let i = 0; i < spec.totalData; i += 1) {
    let val = 0;
    for (let b = 0; b < 8; b += 1) val = (val << 1) | bitBuf[i * 8 + b];
    dataBytes[i] = val;
  }

  // Split into blocks + compute Reed-Solomon EC
  const blocks = [];
  let offset = 0;
  for (let i = 0; i < spec.g1; i += 1) {
    const slice = dataBytes.slice(offset, offset + spec.d1);
    blocks.push({ data: slice, ec: rsRemainder(slice, spec.ec) });
    offset += spec.d1;
  }
  for (let i = 0; i < spec.g2; i += 1) {
    const slice = dataBytes.slice(offset, offset + spec.d2);
    blocks.push({ data: slice, ec: rsRemainder(slice, spec.ec) });
    offset += spec.d2;
  }

  const finalCodewords = [];
  const maxDataLen = Math.max(spec.d1, spec.d2);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of blocks) {
      if (i < blk.data.length) finalCodewords.push(blk.data[i]);
    }
  }
  for (let i = 0; i < spec.ec; i += 1) {
    for (const blk of blocks) finalCodewords.push(blk.ec[i]);
  }

  const finalBits = [];
  for (const cw of finalCodewords) {
    for (let b = 7; b >= 0; b -= 1) finalBits.push((cw >> b) & 1);
  }

  // Matrix + function pattern mask
  const grid = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const setFunc = (r, c, dark) => {
    grid[r][c] = dark ? 1 : 0;
    isFunc[r][c] = 1;
  };

  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = inBox && (dist === 3 || dist <= 1);
        setFunc(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Alignment patterns
  const coords = spec.align;
  for (const rCenter of coords) {
    for (const cCenter of coords) {
      const overlapsFinder =
        (rCenter <= 8 && cCenter <= 8) ||
        (rCenter <= 8 && cCenter >= size - 9) ||
        (rCenter >= size - 9 && cCenter <= 8);
      if (overlapsFinder) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(rCenter + dr, cCenter + dc, dist === 2 || dist === 0);
        }
      }
    }
  }

  // Timing patterns
  for (let i = 8; i < size - 8; i += 1) {
    const dark = i % 2 === 0;
    if (!isFunc[6][i]) setFunc(6, i, dark);
    if (!isFunc[i][6]) setFunc(i, 6, dark);
  }

  // Dark module & format placeholders
  setFunc(size - 8, 8, true);
  for (let i = 0; i < 9; i += 1) {
    if (!isFunc[8][i]) setFunc(8, i, false);
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }
  for (let i = size - 8; i < size; i += 1) {
    if (!isFunc[8][i]) setFunc(8, i, false);
  }
  for (let i = size - 7; i < size; i += 1) {
    if (!isFunc[i][8]) setFunc(i, 8, false);
  }

  // Version info for v >= 7
  if (version >= 7 && QR_VERSION_BITS[version] != null) {
    const vBits = QR_VERSION_BITS[version];
    for (let i = 0; i < 18; i += 1) {
      const dark = ((vBits >> i) & 1) === 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFunc(r, c, dark);
      setFunc(c, r, dark);
    }
  }

  // Zigzag placement
  let bitIdx = 0;
  let upward = true;
  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) rightCol -= 1;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = rightCol - dx;
        if (isFunc[r][c]) continue;
        grid[r][c] = bitIdx < finalBits.length ? finalBits[bitIdx] : 0;
        bitIdx += 1;
      }
    }
    upward = !upward;
  }

  const maskCondition = (maskId, r, c) => {
    switch (maskId) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  };

  const applyFormatToGrid = (mat, maskId) => {
    const fmt = computeFormatBitsM(maskId);
    // ISO 18004 Figure 25: k=0 (MSB bit 14) -> (8,0)..(8,5),(8,7),(8,8),(7,8),(5,8)..(0,8)
    for (let k = 0; k < 15; k += 1) {
      const dark = ((fmt >> (14 - k)) & 1) === 1 ? 1 : 0;
      if (k <= 5) mat[8][k] = dark;
      else if (k === 6) mat[8][7] = dark;
      else if (k === 7) mat[8][8] = dark;
      else if (k === 8) mat[7][8] = dark;
      else mat[14 - k][8] = dark;
      // Copy 2: k=0..6 -> (size-1..size-7, 8); k=7..14 -> (8, size-8..size-1)
      if (k <= 6) mat[size - 1 - k][8] = dark;
      else mat[8][size - 15 + k] = dark;
    }
  };

  const scorePenalty = (mat) => {
    let penalty = 0;
    // Rule 1: 5+ same color in row/col
    for (let r = 0; r < size; r += 1) {
      let runCol = mat[r][0];
      let runLen = 1;
      for (let c = 1; c < size; c += 1) {
        if (mat[r][c] === runCol) {
          runLen += 1;
          if (runLen === 5) penalty += 3;
          else if (runLen > 5) penalty += 1;
        } else {
          runCol = mat[r][c];
          runLen = 1;
        }
      }
    }
    for (let c = 0; c < size; c += 1) {
      let runCol = mat[0][c];
      let runLen = 1;
      for (let r = 1; r < size; r += 1) {
        if (mat[r][c] === runCol) {
          runLen += 1;
          if (runLen === 5) penalty += 3;
          else if (runLen > 5) penalty += 1;
        } else {
          runCol = mat[r][c];
          runLen = 1;
        }
      }
    }
    // Rule 2: 2x2 blocks
    for (let r = 0; r < size - 1; r += 1) {
      for (let c = 0; c < size - 1; c += 1) {
        const v = mat[r][c];
        if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) {
          penalty += 3;
        }
      }
    }
    // Rule 4: dark ratio
    let darkCount = 0;
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (mat[r][c]) darkCount += 1;
      }
    }
    const pct = (darkCount * 100) / (size * size);
    const k = Math.floor(Math.abs(pct - 50) / 5);
    penalty += k * 10;
    return penalty;
  };

  let bestMask = 0;
  let bestScore = Infinity;
  let bestGrid = null;
  for (let m = 0; m < 8; m += 1) {
    const candidate = grid.map((row) => new Uint8Array(row));
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (!isFunc[r][c] && maskCondition(m, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    applyFormatToGrid(candidate, m);
    const pen = scorePenalty(candidate);
    if (pen < bestScore) {
      bestScore = pen;
      bestMask = m;
      bestGrid = candidate;
    }
  }
  return { version, size, mask: bestMask, modules: bestGrid };
}

function qrModulesToSvgPath(matrix, x0, y0, boxSize) {
  const { size, modules } = matrix;
  const cell = boxSize / size;
  let d = "";
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (!modules[r][c]) continue;
      const rx = (x0 + c * cell).toFixed(3);
      const ry = (y0 + r * cell).toFixed(3);
      const rw = (cell + 0.04).toFixed(3);
      d += `M${rx} ${ry}h${rw}v${rw}h-${rw}z`;
    }
  }
  return d;
}

// ---------------------------------------------------------------------------
// Swiss Horology Master Disc Artwork (100% Pure Vector SVG)
// ---------------------------------------------------------------------------
function escapeXml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function paletteForTier(tier) {
  const key = String(tier || "GOLD").trim().toUpperCase();
  return TIER_PALETTES[key] || TIER_PALETTES.GOLD;
}

function renderMasterDiscGroup({ uid, tier, certificateId, isDemo, cx, cy, outerRadius }) {
  const p = paletteForTier(tier);
  const s = outerRadius / 460;
  const certTxt = String(certificateId || "VDAW-VERIFIED").toUpperCase();
  const topRibbon = isDemo
    ? `VERIDAW  ·  DEMO PREVIEW  ·  ${p.name}`
    : `VERIDAW  ·  CERTIFIED HUMAN  ·  ${p.name}`;

  // Concentric vinyl grooves (radius 176 to 342 in 460-unit local space)
  let groovesSvg = "";
  for (let r = 176; r <= 344; r += 6) {
    const isMajor = (r - 176) % 24 === 0;
    const opacity = isMajor ? "0.28" : "0.11";
    const sw = isMajor ? "1.3" : "0.85";
    groovesSvg += `<circle cx="0" cy="0" r="${r}" fill="none" stroke="${p.groove}" stroke-width="${sw}" stroke-opacity="${opacity}"/>`;
  }

  // 60 precision Swiss horology bezel ticks on radius 365..383 (clear of circular text)
  let ticksSvg = "";
  for (let i = 0; i < 60; i += 1) {
    const angle = (i * 6 * Math.PI) / 180;
    const isHour = i % 5 === 0;
    const r1 = isHour ? 364 : 371;
    const r2 = 383;
    const x1 = (Math.cos(angle) * r1).toFixed(2);
    const y1 = (Math.sin(angle) * r1).toFixed(2);
    const x2 = (Math.cos(angle) * r2).toFixed(2);
    const y2 = (Math.sin(angle) * r2).toFixed(2);
    const sw = isHour ? "2.6" : "1.1";
    const op = isHour ? "0.85" : "0.35";
    ticksSvg += `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${p.light}" stroke-width="${sw}" stroke-opacity="${op}" stroke-linecap="round"/>`;
  }

  // Specular light sheen wedges evoking pressed studio lacquer vinyl
  const defs = `
    <linearGradient id="${uid}-rim" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${p.light}"/>
      <stop offset="28%" stop-color="${p.mid}"/>
      <stop offset="52%" stop-color="${p.sheen}"/>
      <stop offset="76%" stop-color="${p.mid}"/>
      <stop offset="100%" stop-color="${p.deep}"/>
    </linearGradient>
    <radialGradient id="${uid}-disc" cx="42%" cy="38%" r="65%">
      <stop offset="0%" stop-color="${p.discBg1}"/>
      <stop offset="100%" stop-color="${p.discBg2}"/>
    </radialGradient>
    <linearGradient id="${uid}-sheen" x1="15%" y1="10%" x2="85%" y2="90%">
      <stop offset="0%" stop-color="${p.light}" stop-opacity="0.22"/>
      <stop offset="45%" stop-color="${p.mid}" stop-opacity="0.02"/>
      <stop offset="55%" stop-color="${p.mid}" stop-opacity="0.02"/>
      <stop offset="100%" stop-color="${p.light}" stop-opacity="0.18"/>
    </linearGradient>
    <radialGradient id="${uid}-hub" cx="35%" cy="30%" r="75%">
      <stop offset="0%" stop-color="${p.light}"/>
      <stop offset="55%" stop-color="${p.mid}"/>
      <stop offset="100%" stop-color="${p.deep}"/>
    </radialGradient>
    <path id="${uid}-arc-top" d="M -404,0 A 404,404 0 1,1 404,0"/>
    <path id="${uid}-arc-bot" d="M -422,0 A 422,422 0 0,0 422,0"/>
  `;

  const body = `
    <g transform="translate(${cx} ${cy}) scale(${s.toFixed(6)})">
      <!-- Outer contrast ring for dark OR light backgrounds -->
      <circle cx="0" cy="0" r="458" fill="#0B0C0F"/>
      <circle cx="0" cy="0" r="450" fill="none" stroke="url(#${uid}-rim)" stroke-width="10"/>
      <circle cx="0" cy="0" r="442" fill="#121318" stroke="${p.deep}" stroke-width="1.5"/>

      <!-- Chapter ring circular typography -->
      <text fill="${p.light}" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="25" font-weight="800" letter-spacing="5.5">
        <textPath href="#${uid}-arc-top" startOffset="50%" text-anchor="middle">${escapeXml(topRibbon)}</textPath>
      </text>
      <text fill="${p.ringAccent}" font-family="ui-monospace, Consolas, 'Courier New', monospace" font-size="21" font-weight="700" letter-spacing="2.4">
        <textPath href="#${uid}-arc-bot" startOffset="50%" text-anchor="middle">${escapeXml(certTxt)}</textPath>
      </text>

      <!-- Horology 60-tick inner chapter ring -->
      <circle cx="0" cy="0" r="360" fill="none" stroke="url(#${uid}-rim)" stroke-width="2" stroke-opacity="0.58"/>
      ${ticksSvg}

      <!-- Pressed Master Lacquer Disc -->
      <circle cx="0" cy="0" r="350" fill="url(#${uid}-disc)" stroke="${p.mid}" stroke-width="2" stroke-opacity="0.65"/>
      <path d="M 0,0 L -240,-255 A 346,346 0 0,1 65,-340 Z" fill="${p.light}" fill-opacity="0.06"/>
      <path d="M 0,0 L 240,255 A 346,346 0 0,1 -65,340 Z" fill="${p.light}" fill-opacity="0.06"/>
      <circle cx="0" cy="0" r="346" fill="url(#${uid}-sheen)"/>
      ${groovesSvg}

      <!-- Brushed Metallic Center Medallion -->
      <circle cx="0" cy="0" r="160" fill="url(#${uid}-hub)" stroke="#0B0C0F" stroke-width="4"/>
      <circle cx="0" cy="0" r="147" fill="#101115" stroke="${p.light}" stroke-width="1.5" stroke-opacity="0.5"/>
      <circle cx="0" cy="0" r="134" fill="none" stroke="${p.mid}" stroke-width="1" stroke-opacity="0.35" stroke-dasharray="4 6"/>

      <!-- Official VeriDAW Swiss Phase Seal Logo Centered -->
      <g transform="translate(-82 -82) scale(1.28125)">
        <path d="${LOGO_LEFT_ARM_D}" fill="#F4F4F6"/>
        <path d="${LOGO_RIGHT_ARM_D}" fill="url(#${uid}-rim)"/>
        <path d="${LOGO_KEYSTONE_D}" fill="${p.keystone}"/>
      </g>
    </g>
  `;
  return { defs, body };
}

export function buildDiscStickerSvg({ tier = "GOLD", certificateId = "VDAW-VERIFIED", isDemo = false } = {}) {
  const disc = renderMasterDiscGroup({
    uid: "stk",
    tier,
    certificateId,
    isDemo,
    cx: 512,
    cy: 512,
    outerRadius: 484,
  });
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024" role="img" aria-label="VeriDAW Certified Disc Sticker (${escapeXml(tier)})">`,
    `<defs>${disc.defs}</defs>`,
    disc.body,
    `</svg>`,
  ].join("");
}

export function buildCollectorCardSvg({
  tier = "GOLD",
  certificateId = "VDAW-DEMO",
  scoreTotal = 92,
  craftLabel = "Human-Made · Ableton Live",
  verifyUrl = "https://veridaw.org/",
  issuedDate = "2026-12-13",
  isDemo = false,
} = {}) {
  const p = paletteForTier(tier);
  const disc = renderMasterDiscGroup({
    uid: "crd",
    tier,
    certificateId,
    isDemo,
    cx: 540,
    cy: 438,
    outerRadius: 274,
  });

  const qrMatrix = encodeQrMatrix(verifyUrl);
  const qrBoxSize = 164;
  const qrOriginX = 815;
  const qrOriginY = 795;
  const qrPath = qrModulesToSvgPath(qrMatrix, qrOriginX, qrOriginY, qrBoxSize);

  const tierTitle = isDemo
    ? `VERIDAW DEMO · ${p.name} (${scoreTotal}/100)`
    : `VERIDAW ${p.name} · ${scoreTotal}/100`;
  const statusPill = isDemo ? "DEMO PREVIEW" : "CERTIFIED HUMAN";

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1080 1080" width="1080" height="1080" role="img" aria-label="VeriDAW Collector Card">
  <defs>
    <radialGradient id="crd-bg" cx="50%" cy="40%" r="68%">
      <stop offset="0%" stop-color="#1E1F26"/>
      <stop offset="55%" stop-color="#131419"/>
      <stop offset="100%" stop-color="#0B0C0F"/>
    </radialGradient>
    <radialGradient id="crd-halo" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="${p.mid}" stop-opacity="0.22"/>
      <stop offset="65%" stop-color="${p.mid}" stop-opacity="0.05"/>
      <stop offset="100%" stop-color="${p.mid}" stop-opacity="0"/>
    </radialGradient>
    ${disc.defs}
  </defs>

  <!-- Matte Obsidian Plaque Background -->
  <rect x="0" y="0" width="1080" height="1080" fill="url(#crd-bg)"/>
  <rect x="28" y="28" width="1024" height="1024" rx="34" fill="none" stroke="url(#crd-rim)" stroke-width="2" stroke-opacity="0.65"/>
  <rect x="44" y="44" width="992" height="992" rx="24" fill="none" stroke="#FFFFFF" stroke-width="1" stroke-opacity="0.07"/>

  <!-- Subtle Radial Metallic Halo Behind Disc -->
  <circle cx="540" cy="438" r="350" fill="url(#crd-halo)"/>

  <!-- Header Row -->
  <g transform="translate(76 74) scale(0.32)">
    <path d="${LOGO_LEFT_ARM_D}" fill="#F4F4F6"/>
    <path d="${LOGO_RIGHT_ARM_D}" fill="url(#crd-rim)"/>
    <path d="${LOGO_KEYSTONE_D}" fill="${p.keystone}"/>
  </g>
  <text x="130" y="104" fill="#F4F4F6" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="30" font-weight="800" letter-spacing="1.2">VeriDAW</text>
  <rect x="742" y="74" width="262" height="40" rx="20" fill="${p.mid}" fill-opacity="0.16" stroke="${p.mid}" stroke-width="1.5"/>
  <text x="873" y="100" fill="${p.light}" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="16" font-weight="800" letter-spacing="2.2" text-anchor="middle">${escapeXml(statusPill)}</text>

  <!-- Central Master Disc -->
  ${disc.body}

  <!-- Lower Hairline Divider -->
  <line x1="76" y1="744" x2="1004" y2="744" stroke="#FFFFFF" stroke-width="1" stroke-opacity="0.12"/>

  <!-- Bottom Left Certification Ledger -->
  <text x="76" y="806" fill="url(#crd-rim)" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="38" font-weight="800" letter-spacing="1.1">${escapeXml(tierTitle)}</text>
  <text x="76" y="852" fill="#E4E6EC" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="24" font-weight="600">${escapeXml(craftLabel)}</text>
  <text x="76" y="904" fill="${p.ringAccent}" font-family="ui-monospace, Consolas, 'Courier New', monospace" font-size="22" font-weight="700" letter-spacing="1.2">${escapeXml(certificateId)}</text>
  <text x="76" y="950" fill="#9CA3AF" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="19" font-weight="500">Offline DAW Provenance · C2PA · ${escapeXml(issuedDate)}</text>
  <text x="76" y="990" fill="#F4F4F6" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="21" font-weight="700" letter-spacing="0.4">veridaw.org</text>

  <!-- Bottom Right Crisp White QR Verification Plate -->
  <rect x="790" y="770" width="214" height="214" rx="14" fill="#FFFFFF"/>
  <path d="${qrPath}" fill="#0D0E12"/>
  <text x="897" y="1008" fill="${p.ringAccent}" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="14" font-weight="800" letter-spacing="2.2" text-anchor="middle">SCAN TO VERIFY</text>
</svg>`;
}

export function buildWebBadgeSvg({ tier = "GOLD", scoreTotal = 92, certificateId = "VDAW" } = {}) {
  const p = paletteForTier(tier);
  const label = `VERIDAW ${p.name} · ${scoreTotal}/100`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 56" width="320" height="56" role="img" aria-label="${escapeXml(label)} (${escapeXml(certificateId)})">
  <defs>
    <linearGradient id="bdg-rim" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="${p.light}"/>
      <stop offset="50%" stop-color="${p.mid}"/>
      <stop offset="100%" stop-color="${p.deep}"/>
    </linearGradient>
  </defs>
  <rect x="1.5" y="1.5" width="317" height="53" rx="26.5" fill="#131419" stroke="url(#bdg-rim)" stroke-width="2"/>
  <circle cx="28" cy="28" r="18" fill="#1C1D24" stroke="url(#bdg-rim)" stroke-width="2"/>
  <circle cx="28" cy="28" r="13" fill="none" stroke="${p.groove}" stroke-width="0.7" stroke-opacity="0.35"/>
  <circle cx="28" cy="28" r="9" fill="none" stroke="${p.groove}" stroke-width="0.7" stroke-opacity="0.35"/>
  <g transform="translate(17 17) scale(0.172)">
    <path d="${LOGO_LEFT_ARM_D}" fill="#F4F4F6"/>
    <path d="${LOGO_RIGHT_ARM_D}" fill="url(#bdg-rim)"/>
    <path d="${LOGO_KEYSTONE_D}" fill="${p.keystone}"/>
  </g>
  <text x="58" y="25" fill="url(#bdg-rim)" font-family="'Segoe UI', Inter, Arial, sans-serif" font-size="13" font-weight="800" letter-spacing="1.2">${escapeXml(label)}</text>
  <text x="58" y="41" fill="#A1A7B3" font-family="ui-monospace, Consolas, 'Courier New', monospace" font-size="10.5" font-weight="600">${escapeXml(certificateId)} · veridaw.org</text>
</svg>`;
}

export function svgToDataUri(svgString) {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svgString)}`;
}

export async function renderSvgToPngDataUrl(svgString, width, height) {
  const dataUri = svgToDataUri(svgString);
  const img = new Image();
  img.decoding = "async";
  await new Promise((resolve, reject) => {
    img.onload = () => resolve();
    img.onerror = () => reject(new Error("Failed to rasterize collector SVG"));
    img.src = dataUri;
  });
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas 2D context unavailable");
  ctx.clearRect(0, 0, width, height);
  ctx.drawImage(img, 0, 0, width, height);
  return canvas.toDataURL("image/png");
}

export function triggerDownload(urlOrDataUri, filename) {
  const link = document.createElement("a");
  link.href = urlOrDataUri;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
}
