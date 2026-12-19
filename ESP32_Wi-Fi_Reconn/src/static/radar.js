(() => {
  "use strict";

  // ---- Stato client ----
  const state = {
    snapshot: null,
    layoutMode: "channel", // "channel" | "topology"
    showAps: true,
    showDevices: true,
    showLabels: true,
    showLinks: true,
    pinPositions: false,
    minRssi: -95,
    searchQuery: "",
    riskFilter: "ALL",
    activeTab: "aps",
    lockedTarget: null, // { kind: "ap" | "device", id: string }
    hoveredBlip: null,
    audioEnabled: false,
    sweepAngle: -Math.PI / 2,
    lastFrameTs: performance.now(),
    blipsOnScreen: [], // { kind, id, x, y, r, data }
    smoothedRadius: new Map(), // id -> smoothed normalized radius
    smoothedAngle: new Map(), // id -> smoothed angle in radians
    pingMap: new Map(), // id -> 0..1 intensity
    prevAngleDelta: new Map(),
    knownAlerts: new Set(),
  };

  // ---- Audio WebAPI opzionale ----
  let audioCtx = null;
  function playTone(freq, duration = 0.08, type = "sine", gainVal = 0.03) {
    if (!state.audioEnabled) return;
    try {
      if (!audioCtx) {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (!Ctx) return;
        audioCtx = new Ctx();
      }
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      gain.gain.setValueAtTime(gainVal, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + duration);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + duration);
    } catch (_) {}
  }

  // ---- Utility ----
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function hashString(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0) / 4294967295;
  }

  function rssiToNormRadius(rssi) {
    // -25 dBm (vicinissimo) -> 0.10 ; -95 dBm (lontano) -> 0.94
    const clamped = Math.max(-95, Math.min(-25, Number(rssi) || -85));
    const t = (clamped - -25) / (-95 - -25); // 0 = vicino, 1 = lontano
    return 0.11 + t * 0.82;
  }

  function riskColor(risk, isEvilTwin = false) {
    if (isEvilTwin || risk === "ALTO") return "#ff334b";
    if (risk === "MEDIO") return "#ffb020";
    return "#00ff9c";
  }

  function computeTargetAngle(item, kind) {
    const id = kind === "ap" ? item.bssid : item.mac;
    const ch = Number(item.channel);

    if (state.layoutMode === "channel" && ch >= 1 && ch <= 13) {
      const sectorSize = (Math.PI * 2) / 13;
      const sectorCenter = -Math.PI / 2 + (ch - 1) * sectorSize;
      // Offset deterministico dentro il settore (-0.36..+0.36 del settore)
      const jitter = (hashString(id) - 0.5) * sectorSize * 0.72;
      return sectorCenter + jitter;
    }

    // Topology mode: raggruppa leggermente per SSID se e' un AP noto
    if (kind === "ap" && item.ssid && item.ssid !== "<hidden>") {
      const base = hashString("SSID:" + item.ssid) * Math.PI * 2 - Math.PI / 2;
      const spread = (hashString(id) - 0.5) * 0.34;
      return base + spread;
    }
    return hashString(id) * Math.PI * 2 - Math.PI / 2;
  }

  function normAngleDiff(a, b) {
    let d = (a - b) % (Math.PI * 2);
    if (d < -Math.PI) d += Math.PI * 2;
    if (d > Math.PI) d -= Math.PI * 2;
    return d;
  }

  // ---- Elementi DOM ----
  const radarCanvas = document.getElementById("radarCanvas");
  const rctx = radarCanvas.getContext("2d");
  const spectrumCanvas = document.getElementById("spectrumCanvas");
  const sctx = spectrumCanvas.getContext("2d");
  const tooltip = document.getElementById("radarTooltip");

  const dom = {
    alertBanner: document.getElementById("alertBanner"),
    alertStateLabel: document.getElementById("alertStateLabel"),
    metricAps: document.getElementById("metricAps"),
    metricHigh: document.getElementById("metricHigh"),
    metricTwins: document.getElementById("metricTwins"),
    metricDevices: document.getElementById("metricDevices"),
    metricChannel: document.getElementById("metricChannel"),
    metricPackets: document.getElementById("metricPackets"),
    portSelect: document.getElementById("portSelect"),
    applyModeBtn: document.getElementById("applyModeBtn"),
    espOverlay: document.getElementById("espOverlay"),
    btnAudio: document.getElementById("btnAudio"),
    connStatusPill: document.getElementById("connStatusPill"),
    serialStatusPill: document.getElementById("serialStatusPill"),
    telegramStatusPill: document.getElementById("telegramStatusPill"),
    serialErrorText: document.getElementById("serialErrorText"),
    hudClock: document.getElementById("hudClock"),
    evilTwinBox: document.getElementById("evilTwinBox"),
    evilTwinList: document.getElementById("evilTwinList"),
    apList: document.getElementById("apList"),
    deviceList: document.getElementById("deviceList"),
    eventList: document.getElementById("eventList"),
    searchInput: document.getElementById("searchInput"),
    inspectorEmpty: document.getElementById("inspectorEmpty"),
    inspectorContent: document.getElementById("inspectorContent"),
    clearLockBtn: document.getElementById("clearLockBtn"),
    activeChBadge: document.getElementById("activeChBadge"),
    radarModeReadout: document.getElementById("radarModeReadout"),
    radarRangeReadout: document.getElementById("radarRangeReadout"),
    rssiRange: document.getElementById("rssiRange"),
    rssiRangeVal: document.getElementById("rssiRangeVal"),
    btnLayoutChannel: document.getElementById("btnLayoutChannel"),
    btnLayoutTopology: document.getElementById("btnLayoutTopology"),
    toggleAps: document.getElementById("toggleAps"),
    toggleDevices: document.getElementById("toggleDevices"),
    toggleLabels: document.getElementById("toggleLabels"),
    toggleLinks: document.getElementById("toggleLinks"),
    togglePinPos: document.getElementById("togglePinPos"),
  };

  // ---- Resize Canvas HiDPI ----
  function resizeCanvasToParent(canvas) {
    const parent = canvas.parentElement;
    if (!parent) return;
    const rect = parent.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(200, Math.floor(rect.width));
    const h = Math.max(200, Math.floor(rect.height));
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
  }

  new ResizeObserver(() => resizeCanvasToParent(radarCanvas)).observe(radarCanvas.parentElement);
  resizeCanvasToParent(radarCanvas);

  // ---- Filtri ----
  function matchesApFilter(ap) {
    if (ap.rssi < state.minRssi) return false;
    if (state.riskFilter !== "ALL" && ap.risk !== state.riskFilter) return false;
    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const hay = `${ap.ssid} ${ap.bssid} ${ap.vendor} ${ap.auth}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function matchesDeviceFilter(dev) {
    if (dev.rssi < state.minRssi) return false;
    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      const hay = `${dev.mac} ${dev.vendor}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  // ---- Rendering Radar (60fps) ----
  function renderRadar(nowTs) {
    const dt = Math.min(0.1, (nowTs - state.lastFrameTs) / 1000);
    state.lastFrameTs = nowTs;

    resizeCanvasToParent(radarCanvas);
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const width = radarCanvas.width / dpr;
    const height = radarCanvas.height / dpr;

    rctx.save();
    rctx.scale(dpr, dpr);
    rctx.clearRect(0, 0, width, height);

    const cx = width / 2;
    const cy = height / 2 - 4;
    const maxR = Math.max(100, Math.min(width, height) * 0.455);

    const snap = state.snapshot;
    const isAlert = snap && snap.alert_state === "ALERT";
    const primaryCol = isAlert ? "255, 51, 75" : "0, 255, 156";

    // Avanza sweep beam solo quando l'ESP32 e' connesso
    const isOnline = snap && snap.serial && snap.serial.status.startsWith("ONLINE");
    if (isOnline) {
      state.sweepAngle = (state.sweepAngle + dt * 1.45) % (Math.PI * 2);
    }

    // 1. Sfondo disco radar
    const bgGrad = rctx.createRadialGradient(cx, cy, 4, cx, cy, maxR);
    bgGrad.addColorStop(0, `rgba(${primaryCol}, 0.08)`);
    bgGrad.addColorStop(0.65, `rgba(0, 25, 16, 0.35)`);
    bgGrad.addColorStop(1, `rgba(2, 8, 6, 0.85)`);
    rctx.fillStyle = bgGrad;
    rctx.beginPath();
    rctx.arc(cx, cy, maxR, 0, Math.PI * 2);
    rctx.fill();

    // 2. Settore canale attivo (in CH SECTORS mode)
    const activeCh = snap ? Number(snap.current_channel) : 1;
    if (state.layoutMode === "channel" && activeCh >= 1 && activeCh <= 13) {
      const sectorSize = (Math.PI * 2) / 13;
      const startA = -Math.PI / 2 + (activeCh - 1) * sectorSize - sectorSize / 2;
      const endA = startA + sectorSize;
      rctx.fillStyle = `rgba(${primaryCol}, 0.075)`;
      rctx.beginPath();
      rctx.moveTo(cx, cy);
      rctx.arc(cx, cy, maxR, startA, endA);
      rctx.closePath();
      rctx.fill();
    }

    // 3. Cerchi concentrici RSSI
    const rings = [
      { rssi: -35, label: "-35 dBm (CLOSE)" },
      { rssi: -50, label: "-50 dBm" },
      { rssi: -65, label: "-65 dBm" },
      { rssi: -80, label: "-80 dBm" },
      { rssi: -95, label: "-95 dBm (EDGE)" },
    ];
    rctx.font = '10px "Cascadia Mono", Consolas, monospace';
    rctx.textAlign = "left";
    rings.forEach((ring, idx) => {
      const rad = rssiToNormRadius(ring.rssi) * maxR;
      rctx.strokeStyle = idx === rings.length - 1
        ? `rgba(${primaryCol}, 0.5)`
        : `rgba(${primaryCol}, 0.18)`;
      rctx.lineWidth = idx === rings.length - 1 ? 1.5 : 1;
      rctx.setLineDash(idx % 2 === 1 ? [4, 4] : []);
      rctx.beginPath();
      rctx.arc(cx, cy, rad, 0, Math.PI * 2);
      rctx.stroke();
      rctx.setLineDash([]);

      rctx.fillStyle = `rgba(${primaryCol}, 0.55)`;
      rctx.fillText(ring.label, cx + 5, cy - rad + 11);
    });

    // 4. Raggi / Settori 13 canali oppure croce cardinale
    if (state.layoutMode === "channel") {
      const sectorSize = (Math.PI * 2) / 13;
      for (let ch = 1; ch <= 13; ch++) {
        const centerA = -Math.PI / 2 + (ch - 1) * sectorSize;
        const borderA = centerA - sectorSize / 2;
        rctx.strokeStyle = `rgba(${primaryCol}, 0.11)`;
        rctx.lineWidth = 1;
        rctx.beginPath();
        rctx.moveTo(cx, cy);
        rctx.lineTo(cx + Math.cos(borderA) * maxR, cy + Math.sin(borderA) * maxR);
        rctx.stroke();

        // Etichetta canale sulla corona esterna
        const lx = cx + Math.cos(centerA) * (maxR + 14);
        const ly = cy + Math.sin(centerA) * (maxR + 14);
        rctx.textAlign = "center";
        rctx.textBaseline = "middle";
        const isCurr = ch === activeCh;
        rctx.fillStyle = isCurr ? "#ffffff" : `rgba(${primaryCol}, 0.65)`;
        rctx.font = isCurr
          ? 'bold 11px "Cascadia Mono", Consolas, monospace'
          : '10px "Cascadia Mono", Consolas, monospace';
        rctx.fillText(`C${ch}`, lx, ly);
      }
    } else {
      // Croce tattica + tacche goniometriche
      rctx.strokeStyle = `rgba(${primaryCol}, 0.16)`;
      rctx.lineWidth = 1;
      rctx.beginPath();
      rctx.moveTo(cx - maxR, cy);
      rctx.lineTo(cx + maxR, cy);
      rctx.moveTo(cx, cy - maxR);
      rctx.lineTo(cx, cy + maxR);
      rctx.stroke();

      for (let deg = 0; deg < 360; deg += 15) {
        const radA = (deg * Math.PI) / 180;
        const inner = deg % 45 === 0 ? maxR - 9 : maxR - 4;
        rctx.strokeStyle = `rgba(${primaryCol}, ${deg % 45 === 0 ? 0.5 : 0.22})`;
        rctx.beginPath();
        rctx.moveTo(cx + Math.cos(radA) * inner, cy + Math.sin(radA) * inner);
        rctx.lineTo(cx + Math.cos(radA) * maxR, cy + Math.sin(radA) * maxR);
        rctx.stroke();
      }
    }

    // 5. Scia luminosa Sweep Soliton
    const trailSteps = 22;
    const trailArc = 0.58;
    for (let i = 0; i < trailSteps; i++) {
      const a0 = state.sweepAngle - (i / trailSteps) * trailArc;
      const a1 = state.sweepAngle - ((i + 1) / trailSteps) * trailArc;
      const alpha = (1 - i / trailSteps) * 0.22;
      rctx.fillStyle = `rgba(${primaryCol}, ${alpha.toFixed(3)})`;
      rctx.beginPath();
      rctx.moveTo(cx, cy);
      rctx.arc(cx, cy, maxR, a1, a0);
      rctx.closePath();
      rctx.fill();
    }

    // Linea frontale sweep
    rctx.strokeStyle = `rgba(${primaryCol}, 0.9)`;
    rctx.lineWidth = 2;
    rctx.beginPath();
    rctx.moveTo(cx, cy);
    rctx.lineTo(cx + Math.cos(state.sweepAngle) * maxR, cy + Math.sin(state.sweepAngle) * maxR);
    rctx.stroke();

    // 6. Origine ESP32 al centro
    rctx.fillStyle = "#00ff9c";
    rctx.beginPath();
    rctx.arc(cx, cy, 4, 0, Math.PI * 2);
    rctx.fill();
    rctx.strokeStyle = "rgba(0,255,156,0.5)";
    rctx.beginPath();
    rctx.arc(cx, cy, 9, 0, Math.PI * 2);
    rctx.stroke();

    // 7. Disegna i bersagli (APs e Probes)
    state.blipsOnScreen = [];
    const coordByBssid = new Map();

    if (snap) {
      const aps = state.showAps ? snap.networks.filter(matchesApFilter) : [];
      const devs = state.showDevices ? snap.devices.filter(matchesDeviceFilter) : [];

      // Calcola posizioni smussate e ping sweep
      const plotTarget = (item, kind) => {
        const id = kind === "ap" ? item.bssid : item.mac;
        const rssiForRadar = item.rssi_radar !== undefined ? item.rssi_radar : item.rssi;
        const targetNormR = rssiToNormRadius(rssiForRadar);
        const hasPrevR = state.smoothedRadius.has(id);
        const prevR = hasPrevR ? state.smoothedRadius.get(id) : targetNormR;
        const diffR = targetNormR - prevR;
        // Deadband ~4 dBm (0.045) o blocco posizione (PIN POS) per evitare micro-oscillazioni RF
        const smoothR = (state.pinPositions && hasPrevR) || Math.abs(diffR) < 0.045
          ? prevR
          : prevR + diffR * Math.min(1, dt * 1.6);
        state.smoothedRadius.set(id, smoothR);

        const targetAngle = computeTargetAngle(item, kind);
        const hasPrevA = state.smoothedAngle.has(id);
        const prevA = hasPrevA ? state.smoothedAngle.get(id) : targetAngle;
        const dA = normAngleDiff(targetAngle, prevA);
        // Anche con PIN POS attivo, aggiorniamo l'angolo se cambia canale/settore (|dA| > 0.08 rad)
        const angle = (state.pinPositions && hasPrevA && Math.abs(dA) <= 0.08)
          ? prevA
          : prevA + dA * Math.min(1, dt * 3.5);
        state.smoothedAngle.set(id, angle);

        const px = cx + Math.cos(angle) * (smoothR * maxR);
        const py = cy + Math.sin(angle) * (smoothR * maxR);

        // Rileva attraversamento dello sweep per effetto sonar ping
        const dAngle = normAngleDiff(state.sweepAngle, angle);
        const prevDelta = state.prevAngleDelta.get(id);
        if (prevDelta !== undefined && prevDelta < 0 && dAngle >= 0) {
          state.pingMap.set(id, 1.0);
        }
        state.prevAngleDelta.set(id, dAngle);

        const ping = Math.max(0, (state.pingMap.get(id) || 0) - dt * 1.4);
        state.pingMap.set(id, ping);

        return { id, px, py, ping };
      };

      // Precalcola coordinate AP e Device per separazione anti-sovrapposizione
      const allNodes = [
        ...aps.map((ap) => ({ kind: "ap", item: ap, ...plotTarget(ap, "ap") })),
        ...devs.map((dev) => ({ kind: "device", item: dev, ...plotTarget(dev, "device") })),
      ];
      allNodes.forEach((n) => {
        n.baseX = n.px;
        n.baseY = n.py;
      });
      resolveBlipCollisions(allNodes, cx, cy, maxR);

      const apNodes = allNodes.filter((n) => n.kind === "ap");
      const devNodes = allNodes.filter((n) => n.kind === "device");
      apNodes.forEach((n) => coordByBssid.set(n.id, n));

      // Disegna link Evil Twin / Multi-AP
      if (state.showLinks && snap.evil_twins) {
        snap.evil_twins.forEach((et) => {
          if (et.bssids.length < 2) return;
          const pts = et.bssids.map((b) => coordByBssid.get(b)).filter(Boolean);
          if (pts.length < 2) return;

          rctx.save();
          rctx.setLineDash([5, 5]);
          rctx.lineWidth = et.is_alarm ? 1.8 : 1.1;
          rctx.strokeStyle = et.is_alarm
            ? `rgba(255, 51, 75, ${0.55 + 0.35 * Math.sin(nowTs / 180)})`
            : "rgba(0, 255, 156, 0.35)";
          for (let i = 0; i < pts.length - 1; i++) {
            rctx.beginPath();
            rctx.moveTo(pts[i].px, pts[i].py);
            rctx.lineTo(pts[i + 1].px, pts[i + 1].py);
            rctx.stroke();
          }
          rctx.restore();
        });
      }

      const labelTasks = [];
      const occupiedBoxes = [
        // Riservato al centro ESP32
        { x: cx - 12, y: cy - 12, w: 24, h: 24 },
      ];

      // Disegna Device (Probe Request) come quadrati compatti
      devNodes.forEach((node) => {
        const { id, px, py, ping, item: dev } = node;
        const col = dev.randomizzato ? "#a78bfa" : "#38bdf8";
        const isLocked = state.lockedTarget && state.lockedTarget.kind === "device" && state.lockedTarget.id === id;

        if (ping > 0.05) {
          rctx.strokeStyle = col;
          rctx.globalAlpha = ping * 0.55;
          rctx.lineWidth = 1.2;
          rctx.beginPath();
          rctx.arc(px, py, 5 + (1 - ping) * 14, 0, Math.PI * 2);
          rctx.stroke();
          rctx.globalAlpha = 1;
        }

        rctx.fillStyle = col;
        rctx.fillRect(px - 3.5, py - 3.5, 7, 7);
        rctx.strokeStyle = "#ffffff";
        rctx.lineWidth = 0.8;
        rctx.strokeRect(px - 3.5, py - 3.5, 7, 7);

        occupiedBoxes.push({ x: px - 6, y: py - 6, w: 12, h: 12 });
        if (state.showLabels) {
          labelTasks.push({
            kind: "device",
            priority: isLocked ? 100 : 10,
            px,
            py,
            text: dev.mac.slice(-5),
            col,
            font: '9px "Cascadia Mono", Consolas, monospace',
            highlight: isLocked,
          });
        }

        if (isLocked) drawLockReticle(rctx, px, py, col, nowTs);
        state.blipsOnScreen.push({ kind: "device", id, x: px, y: py, r: 10, data: dev });
      });

      // Disegna Access Point (diamante tattico + alone)
      apNodes.forEach((node) => {
        const { id, px, py, ping, item: ap } = node;
        const col = riskColor(ap.risk, ap.evil_twin_suspect);
        const isLocked = state.lockedTarget && state.lockedTarget.kind === "ap" && state.lockedTarget.id === id;

        if (ping > 0.05 || ap.evil_twin_suspect) {
          const pulseR = ap.evil_twin_suspect
            ? 8 + ((nowTs / 35) % 18)
            : 7 + (1 - ping) * 16;
          rctx.strokeStyle = col;
          rctx.globalAlpha = ap.evil_twin_suspect ? 0.55 : ping * 0.6;
          rctx.lineWidth = ap.evil_twin_suspect ? 1.6 : 1.2;
          rctx.beginPath();
          rctx.arc(px, py, pulseR, 0, Math.PI * 2);
          rctx.stroke();
          rctx.globalAlpha = 1;
        }

        const size = ap.risk === "ALTO" || ap.evil_twin_suspect ? 7.5 : 6;
        rctx.fillStyle = col;
        rctx.beginPath();
        rctx.moveTo(px, py - size);
        rctx.lineTo(px + size, py);
        rctx.lineTo(px, py + size);
        rctx.lineTo(px - size, py);
        rctx.closePath();
        rctx.fill();

        rctx.strokeStyle = "#04110b";
        rctx.lineWidth = 1;
        rctx.stroke();

        occupiedBoxes.push({ x: px - 9, y: py - 9, w: 18, h: 18 });
        if (state.showLabels) {
          const shortName = ap.ssid === "<hidden>" ? "<HIDDEN>" : ap.ssid.slice(0, 14);
          const tag = ap.evil_twin_suspect ? `[!] ${shortName}` : `${shortName} (${ap.score})`;
          const prio = isLocked ? 100 : (ap.evil_twin_suspect ? 90 : (ap.risk === "ALTO" ? 70 : (ap.risk === "MEDIO" ? 50 : 40)));
          labelTasks.push({
            kind: "ap",
            priority: prio,
            px,
            py,
            text: tag,
            col,
            font: ap.evil_twin_suspect || isLocked
              ? 'bold 10px "Cascadia Mono", Consolas, monospace'
              : '10px "Cascadia Mono", Consolas, monospace',
            highlight: ap.evil_twin_suspect || isLocked,
          });
        }

        if (isLocked) drawLockReticle(rctx, px, py, col, nowTs);
        state.blipsOnScreen.push({ kind: "ap", id, x: px, y: py, r: 12, data: ap });
      });

      if (state.showLabels && labelTasks.length > 0) {
        drawLabelsSmart(rctx, labelTasks, occupiedBoxes, width, height);
      }
    }

    rctx.restore();
    requestAnimationFrame(renderRadar);
  }

  function resolveBlipCollisions(nodes, cx, cy, maxR) {
    if (nodes.length < 2) return;
    nodes.sort((a, b) => (a.kind === b.kind ? a.id.localeCompare(b.id) : (a.kind === "ap" ? -1 : 1)));
    const minR = maxR * 0.09;
    const limitR = maxR * 0.94;
    const sectorSize = (Math.PI * 2) / 13;
    const maxSectorHalf = sectorSize * 0.40;

    nodes.forEach((n) => {
      n.baseR = Math.hypot(n.baseX - cx, n.baseY - cy);
    });

    for (let iter = 0; iter < 10; iter++) {
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const minSep = (a.kind === "ap" && b.kind === "ap")
            ? 24
            : ((a.kind === "ap" || b.kind === "ap") ? 18 : 13);
          let dx = b.px - a.px;
          let dy = b.py - a.py;
          let dist = Math.hypot(dx, dy);

          if (dist < minSep) {
            if (dist < 0.05) {
              const ang = hashString(a.id + ":" + b.id) * Math.PI * 2;
              dx = Math.cos(ang);
              dy = Math.sin(ang);
              dist = 1;
            }
            const overlap = (minSep - dist) * 0.55;
            const ux = dx / dist;
            const uy = dy / dist;

            // I probe (client) non devono mai spostare gli AP dalla loro posizione reale
            const wA = a.kind === "ap" && b.kind === "device" ? 0.0 : 0.5;
            const wB = 1 - wA;
            a.px -= ux * overlap * wA;
            a.py -= uy * overlap * wA;
            b.px += ux * overlap * wB;
            b.py += uy * overlap * wB;
          }
        }
      }

      // Richiamo elastico + vincolo STRETTO dentro il settore del proprio canale
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.px += (n.baseX - n.px) * 0.18;
        n.py += (n.baseY - n.py) * 0.18;
        const rx = n.px - cx;
        const ry = n.py - cy;
        let r = Math.hypot(rx, ry);
        let ang = Math.atan2(ry, rx);

        if (n.kind === "ap") {
          const rLo = Math.max(minR, n.baseR - 20);
          const rHi = Math.min(limitR, n.baseR + 20);
          r = Math.max(rLo, Math.min(rHi, r));
        } else {
          r = Math.max(minR, Math.min(limitR, r));
        }

        if (state.layoutMode === "channel") {
          const ch = Number(n.item.channel);
          if (ch >= 1 && ch <= 13) {
            const sectorCenter = -Math.PI / 2 + (ch - 1) * sectorSize;
            let dTheta = normAngleDiff(ang, sectorCenter);
            if (dTheta > maxSectorHalf) dTheta = maxSectorHalf;
            else if (dTheta < -maxSectorHalf) dTheta = -maxSectorHalf;
            ang = sectorCenter + dTheta;
          }
        }

        n.px = cx + Math.cos(ang) * r;
        n.py = cy + Math.sin(ang) * r;
      }
    }
  }

  function boxesOverlap(a, b) {
    return !(a.x + a.w <= b.x || a.x >= b.x + b.w || a.y + a.h <= b.y || a.y >= b.y + b.h);
  }

  function drawLabelsSmart(ctx, tasks, occupied, width, height) {
    tasks.sort((a, b) => b.priority - a.priority);
    const padX = 4;
    const boxH = 14;
    const minX = 10;
    const maxX = width - 10;
    const minY = 24;
    const maxY = height - 24;

    ctx.save();
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";

    for (const t of tasks) {
      ctx.font = t.font;
      const textW = Math.ceil(ctx.measureText(t.text).width);
      const boxW = textW + padX * 2;

      const candidates = [];
      // Anello 1: posizioni compatte attorno al blip
      const r1 = [
        [t.px + 10, t.py - boxH / 2],
        [t.px + 9, t.py - boxH - 4],
        [t.px + 9, t.py + 5],
        [t.px - 10 - boxW, t.py - boxH / 2],
        [t.px - 9 - boxW, t.py - boxH - 4],
        [t.px - 9 - boxW, t.py + 5],
        [t.px - boxW / 2, t.py - boxH - 8],
        [t.px - boxW / 2, t.py + 9],
      ];
      r1.forEach(([x, y]) => candidates.push({ x, y, leader: false }));

      // Anello 2 e 3 (con leader line) per cluster affollati
      const radii = t.kind === "ap" ? [28, 42, 56] : [24];
      for (const dist of radii) {
        const steps = t.kind === "ap" ? 12 : 8;
        for (let k = 0; k < steps; k++) {
          const ang = (k / steps) * Math.PI * 2;
          const ax = t.px + Math.cos(ang) * dist;
          const ay = t.py + Math.sin(ang) * dist;
          const bx = Math.cos(ang) >= -0.15 ? ax : ax - boxW;
          const by = ay - boxH / 2;
          candidates.push({ x: bx, y: by, leader: true });
        }
      }

      let chosen = null;
      for (const cand of candidates) {
        if (cand.x < minX || cand.x + boxW > maxX || cand.y < minY || cand.y + boxH > maxY) {
          continue;
        }
        const box = { x: cand.x, y: cand.y, w: boxW, h: boxH };
        let hits = false;
        for (let i = 0; i < occupied.length; i++) {
          if (boxesOverlap(box, occupied[i])) {
            hits = true;
            break;
          }
        }
        if (!hits) {
          chosen = { ...box, leader: cand.leader };
          break;
        }
      }

      if (!chosen) {
        // Per i numerosi Probe client saltiamo il testo se non c'e' spazio libero (evita sovrapposizioni)
        continue;
      }

      occupied.push({ x: chosen.x - 2, y: chosen.y - 1, w: chosen.w + 4, h: chosen.h + 2 });

      if (chosen.leader) {
        const anchorX = Math.max(chosen.x, Math.min(t.px, chosen.x + chosen.w));
        const anchorY = Math.max(chosen.y, Math.min(t.py, chosen.y + chosen.h));
        ctx.strokeStyle = t.col;
        ctx.globalAlpha = 0.55;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(t.px, t.py);
        ctx.lineTo(anchorX, anchorY);
        ctx.stroke();
        ctx.globalAlpha = 1;
      }

      // Sfondo scuro leggibile sotto la label
      ctx.fillStyle = "rgba(4, 12, 9, 0.84)";
      ctx.fillRect(chosen.x, chosen.y, chosen.w, chosen.h);
      if (t.highlight) {
        ctx.strokeStyle = t.col;
        ctx.lineWidth = 0.8;
        ctx.strokeRect(chosen.x, chosen.y, chosen.w, chosen.h);
      }

      ctx.fillStyle = t.col;
      ctx.fillText(t.text, chosen.x + padX, chosen.y + chosen.h / 2 + 0.5);
    }

    ctx.restore();
  }

  function drawLockReticle(ctx, x, y, color, nowTs) {
    const pad = 13 + Math.sin(nowTs / 140) * 1.8;
    const len = 6;
    ctx.save();
    ctx.strokeStyle = "#ffffff";
    ctx.lineWidth = 1.6;

    // 4 bracket angolari stile Rainbow Six / Soliton lock
    const corners = [
      [-1, -1], [1, -1], [1, 1], [-1, 1],
    ];
    corners.forEach(([sx, sy]) => {
      const cx = x + sx * pad;
      const cy = y + sy * pad;
      ctx.beginPath();
      ctx.moveTo(cx, cy - sy * len);
      ctx.lineTo(cx, cy);
      ctx.lineTo(cx - sx * len, cy);
      ctx.stroke();
    });

    ctx.strokeStyle = color;
    ctx.globalAlpha = 0.45;
    ctx.beginPath();
    ctx.arc(x, y, pad + 3, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();
  }

  // ---- Spettro Canali 1-13 ----
  function renderSpectrum(snap) {
    const w = spectrumCanvas.width;
    const h = spectrumCanvas.height;
    sctx.clearRect(0, 0, w, h);

    const stats = snap.channel_stats || {};
    const activeCh = Number(snap.current_channel || 1);
    const padX = 12;
    const padBottom = 20;
    const padTop = 10;
    const barW = (w - padX * 2) / 13;

    let maxCount = 1;
    for (let ch = 1; ch <= 13; ch++) {
      const c = stats[String(ch)] || { aps: 0, devices: 0 };
      maxCount = Math.max(maxCount, c.aps + c.devices);
    }

    sctx.font = '9px "Cascadia Mono", Consolas, monospace';
    sctx.textAlign = "center";

    for (let ch = 1; ch <= 13; ch++) {
      const item = stats[String(ch)] || { aps: 0, devices: 0, max_risk: 0 };
      const x = padX + (ch - 1) * barW;
      const bw = Math.max(8, barW - 5);
      const availH = h - padBottom - padTop;

      // Evidenzia canale corrente di hopping
      if (ch === activeCh) {
        sctx.fillStyle = "rgba(0, 255, 156, 0.14)";
        sctx.fillRect(x, padTop - 4, barW - 2, availH + 6);
      }

      const apH = (item.aps / maxCount) * availH;
      const devH = (item.devices / maxCount) * availH;
      const baseY = h - padBottom;

      // Barra AP
      if (apH > 0) {
        sctx.fillStyle = item.max_risk >= 7 ? "#ff334b" : (item.max_risk >= 4 ? "#ffb020" : "#00ff9c");
        sctx.fillRect(x + 1, baseY - apH, bw, apH);
      }
      // Barra Device impilata sopra
      if (devH > 0) {
        sctx.fillStyle = "#38bdf8";
        sctx.fillRect(x + 1, baseY - apH - devH, bw, devH);
      }

      // Label canale (1, 6, 11 evidenziati)
      const isPrimary = ch === 1 || ch === 6 || ch === 11;
      sctx.fillStyle = ch === activeCh ? "#ffffff" : (isPrimary ? "#66ffc2" : "#5e8575");
      sctx.fillText(String(ch), x + bw / 2 + 1, h - 6);
    }
  }

  // ---- Render HUD & Liste ----
  function renderSnapshot(snap) {
    state.snapshot = snap;

    // Suono allarme quando compare un nuovo Evil Twin
    if (snap.evil_twins) {
      snap.evil_twins.forEach((et) => {
        if (et.is_alarm && !state.knownAlerts.has(et.ssid)) {
          state.knownAlerts.add(et.ssid);
          playTone(880, 0.14, "sawtooth", 0.045);
          setTimeout(() => playTone(660, 0.16, "sawtooth", 0.045), 150);
        } else if (!et.is_alarm && state.knownAlerts.has(et.ssid)) {
          state.knownAlerts.delete(et.ssid);
        }
      });
    }

    // Stato globale alert (stile MGS)
    document.body.classList.remove("state-clear", "state-caution", "state-evasion", "state-alert");
    dom.alertBanner.classList.remove("alert-clear", "alert-caution", "alert-evasion", "alert-alert");

    const st = snap.alert_state || "CLEAR";
    if (st === "ALERT") {
      document.body.classList.add("state-alert");
      dom.alertBanner.classList.add("alert-alert");
      dom.alertStateLabel.textContent = "ALERT // EVIL TWIN";
    } else if (st === "EVASION") {
      document.body.classList.add("state-evasion");
      dom.alertBanner.classList.add("alert-evasion");
      dom.alertStateLabel.textContent = "THREAT // HIGH RISK";
    } else if (st === "CAUTION") {
      document.body.classList.add("state-caution");
      dom.alertBanner.classList.add("alert-caution");
      dom.alertStateLabel.textContent = "CAUTION";
    } else {
      document.body.classList.add("state-clear");
      dom.alertBanner.classList.add("alert-clear");
      dom.alertStateLabel.textContent = "CLEAR";
    }

    // Metriche header
    const sum = snap.summary;
    dom.metricAps.textContent = sum.total_aps;
    dom.metricHigh.textContent = sum.high_risk_aps;
    dom.metricTwins.textContent = sum.evil_twin_alarms;
    dom.metricDevices.textContent = sum.total_devices;
    dom.metricChannel.textContent = `${String(snap.current_channel).padStart(2, "0")}/13`;
    dom.metricPackets.textContent = snap.packets_last_5s;
    dom.activeChBadge.textContent = `CH ${String(snap.current_channel).padStart(2, "0")}`;

    // Sub-bar status e stato connessione ESP32
    const isOnline = snap.serial.status.startsWith("ONLINE");
    dom.serialStatusPill.textContent = `SOURCE: ${snap.serial.status}`;
    dom.serialStatusPill.className = "pill " + (isOnline ? "ok" : "err");
    dom.espOverlay.classList.toggle("hidden", isOnline);
    dom.telegramStatusPill.textContent = snap.telegram_enabled ? "TELEGRAM: ARMED" : "TELEGRAM: OFF";
    dom.telegramStatusPill.className = "pill " + (snap.telegram_enabled ? "ok" : "");
    dom.serialErrorText.textContent = snap.serial.error ? `ERR: ${snap.serial.error}` : "";

    // Box Evil Twin
    if (snap.evil_twins && snap.evil_twins.length > 0) {
      dom.evilTwinBox.classList.remove("hidden");
      dom.evilTwinList.innerHTML = snap.evil_twins.map((et) => `
        <div class="evil-twin-item ${et.is_alarm ? "" : "ok-multi"}" data-bssid="${escapeHtml(et.bssids[0])}">
          <div style="display:flex;justify-content:space-between;font-weight:700;">
            <span>${escapeHtml(et.ssid)} (${et.num_bssid} AP)</span>
            <span style="color:${et.is_alarm ? "var(--crimson)" : "var(--phosphor)"}">
              ${et.is_alarm ? "ALLARME" : "MULTI-AP OK"}
            </span>
          </div>
          <div style="color:var(--text-muted);margin-top:2px;">
            Auth: ${escapeHtml(et.auth_distinti.join(", "))} | OUI: ${escapeHtml(et.prefissi_distinti.join(", "))}
          </div>
        </div>
      `).join("");

      dom.evilTwinList.querySelectorAll(".evil-twin-item").forEach((el) => {
        el.addEventListener("click", () => lockTarget("ap", el.dataset.bssid));
      });
    } else {
      dom.evilTwinBox.classList.add("hidden");
    }

    // Lista Access Points
    const filteredAps = snap.networks.filter(matchesApFilter);
    dom.apList.innerHTML = filteredAps.length
      ? filteredAps.map((ap) => {
          const locked = state.lockedTarget?.kind === "ap" && state.lockedTarget.id === ap.bssid;
          return `
            <div class="target-card risk-${escapeHtml(ap.risk)} ${locked ? "locked" : ""}" data-kind="ap" data-id="${escapeHtml(ap.bssid)}">
              <div class="card-top">
                <span class="card-ssid">${escapeHtml(ap.ssid)}</span>
                <span class="score-badge score-${escapeHtml(ap.risk)}">${ap.score}/10</span>
              </div>
              <div class="card-meta">
                <span>${escapeHtml(ap.bssid)}</span>
                <span>CH ${ap.channel} | ${ap.rssi} dBm</span>
              </div>
              <div class="card-tags">
                <span class="tag">${escapeHtml(ap.auth)}</span>
                <span class="tag">${escapeHtml(ap.vendor.slice(0, 20))}</span>
                ${ap.evil_twin_suspect ? '<span class="tag tag-twin">EVIL TWIN</span>' : ""}
              </div>
            </div>
          `;
        }).join("")
      : `<div style="padding:14px;font-size:11px;color:var(--text-muted)">Nessun Access Point corrisponde ai filtri.</div>`;

    // Lista Devices
    const filteredDevs = snap.devices.filter(matchesDeviceFilter);
    dom.deviceList.innerHTML = filteredDevs.length
      ? filteredDevs.map((dev) => {
          const locked = state.lockedTarget?.kind === "device" && state.lockedTarget.id === dev.mac;
          return `
            <div class="target-card ${locked ? "locked" : ""}" data-kind="device" data-id="${escapeHtml(dev.mac)}">
              <div class="card-top">
                <span class="card-ssid">${escapeHtml(dev.mac)}</span>
                <span class="score-badge score-BASSO" style="color:var(--cyan);border-color:var(--cyan)">${dev.rssi} dBm</span>
              </div>
              <div class="card-meta">
                <span>${escapeHtml(dev.vendor)}</span>
                <span>CH ${dev.channel}</span>
              </div>
              <div class="card-tags">
                <span class="tag ${dev.randomizzato ? "tag-rand" : ""}">
                  ${dev.randomizzato ? "MAC RANDOMIZZATO" : "OUI REALE"}
                </span>
                <span class="tag">PROBE x${dev.seen_count}</span>
              </div>
            </div>
          `;
        }).join("")
      : `<div style="padding:14px;font-size:11px;color:var(--text-muted)">Nessun client Probe Request rilevato.</div>`;

    // Click binding liste
    document.querySelectorAll(".target-card").forEach((card) => {
      card.addEventListener("click", () => {
        lockTarget(card.dataset.kind, card.dataset.id);
      });
    });

    // Event Log
    dom.eventList.innerHTML = (snap.events || []).map((ev) => `
      <div class="event-item sev-${escapeHtml(ev.severity)}">
        <div class="event-head">
          <span>[${escapeHtml(ev.kind)}]</span>
          <span>${escapeHtml(ev.time_str)}</span>
        </div>
        <div>${escapeHtml(ev.message)}</div>
      </div>
    `).join("");

    renderInspector(snap);
    renderSpectrum(snap);
  }

  // ---- Target Inspector ----
  function lockTarget(kind, id) {
    state.lockedTarget = { kind, id };
    playTone(580, 0.06, "triangle", 0.03);
    if (state.snapshot) renderSnapshot(state.snapshot);
  }

  function clearLock() {
    state.lockedTarget = null;
    if (state.snapshot) renderSnapshot(state.snapshot);
  }

  function renderInspector(snap) {
    if (!state.lockedTarget) {
      dom.inspectorEmpty.classList.remove("hidden");
      dom.inspectorContent.classList.add("hidden");
      dom.clearLockBtn.classList.add("hidden");
      return;
    }

    const { kind, id } = state.lockedTarget;
    const item = kind === "ap"
      ? snap.networks.find((n) => n.bssid === id)
      : snap.devices.find((d) => d.mac === id);

    if (!item) {
      dom.inspectorEmpty.classList.remove("hidden");
      dom.inspectorContent.classList.add("hidden");
      dom.clearLockBtn.classList.remove("hidden");
      return;
    }

    dom.inspectorEmpty.classList.add("hidden");
    dom.inspectorContent.classList.remove("hidden");
    dom.clearLockBtn.classList.remove("hidden");

    const ttlPct = Math.max(0, Math.min(100, (item.ttl_remaining / item.ttl_max) * 100));

    if (kind === "ap") {
      const bd = item.score_breakdown || { base: 0, proximity: 0, hidden: 0, rssi_avg: item.rssi };
      dom.inspectorContent.innerHTML = `
        <div class="insp-card">
          <div class="insp-title-row">
            <div class="insp-ssid">${escapeHtml(item.ssid)}</div>
            <span class="score-badge score-${escapeHtml(item.risk)}">${item.score}/10 (${escapeHtml(item.risk)})</span>
          </div>
          ${item.evil_twin_suspect ? `<div class="tag tag-twin" style="margin-bottom:8px;display:inline-block;">[!] SOSPETTO EVIL TWIN</div>` : ""}
          <div class="insp-grid">
            <div class="insp-kv"><span>BSSID</span><strong>${escapeHtml(item.bssid)}</strong></div>
            <div class="insp-kv"><span>CIFRATURA</span><strong>${escapeHtml(item.auth)}</strong></div>
            <div class="insp-kv"><span>PRODUTTORE (OUI)</span><strong>${escapeHtml(item.vendor)}</strong></div>
            <div class="insp-kv"><span>CANALE / RSSI</span><strong>CH ${item.channel} / ${item.rssi} dBm</strong></div>
            <div class="insp-kv"><span>BEACON RICEVUTI</span><strong>${item.seen_count}</strong></div>
            <div class="insp-kv"><span>TTL IN CACHE</span><strong>${item.ttl_remaining}s / ${item.ttl_max}s</strong></div>
          </div>
          <div class="ttl-track"><div class="ttl-fill" style="width:${ttlPct.toFixed(0)}%"></div></div>
        </div>

        <div class="insp-card">
          <div style="font-size:10px;color:var(--phosphor);margin-bottom:6px;letter-spacing:0.8px;">
            BREAKDOWN RISK SCORE (analizer.py)
          </div>
          <div class="breakdown-row">
            <span>Base Cifratura (${escapeHtml(item.auth)})</span>
            <strong>+${bd.base}</strong>
          </div>
          <div class="breakdown-row">
            <span>Bonus Vicinanza (RSSI medio ${bd.rssi_avg} dBm)</span>
            <strong>+${bd.proximity}</strong>
          </div>
          <div class="breakdown-row">
            <span>Bonus SSID Nascosto</span>
            <strong>+${bd.hidden}</strong>
          </div>
          <div class="breakdown-row" style="color:var(--phosphor);padding-top:5px;">
            <span>TOTALE (max 10)</span>
            <strong>${item.score}/10</strong>
          </div>
        </div>

        <div class="insp-card">
          <div style="font-size:10px;color:var(--phosphor);margin-bottom:6px;letter-spacing:0.8px;">
            STORICO SEGNALE RSSI (ultimi ${item.rssi_storia.length} campioni)
          </div>
          <canvas id="sparklineCanvas" width="290" height="82" style="width:100%;height:82px;display:block;"></canvas>
        </div>
      `;
    } else {
      dom.inspectorContent.innerHTML = `
        <div class="insp-card">
          <div class="insp-title-row">
            <div class="insp-ssid">${escapeHtml(item.mac)}</div>
            <span class="score-badge score-BASSO" style="color:var(--cyan);border-color:var(--cyan)">CLIENT</span>
          </div>
          <div class="insp-grid">
            <div class="insp-kv"><span>PRODUTTORE (OUI)</span><strong>${escapeHtml(item.vendor)}</strong></div>
            <div class="insp-kv"><span>PRIVACY MAC</span><strong>${item.randomizzato ? "RANDOMIZZATO (0x02)" : "INDIRIZZO REALE"}</strong></div>
            <div class="insp-kv"><span>CANALE / RSSI</span><strong>CH ${item.channel} / ${item.rssi} dBm</strong></div>
            <div class="insp-kv"><span>PROBE REQUEST</span><strong>${item.seen_count} frame</strong></div>
            <div class="insp-kv"><span>TTL IN CACHE</span><strong>${item.ttl_remaining}s / ${item.ttl_max}s</strong></div>
          </div>
          <div class="ttl-track"><div class="ttl-fill" style="width:${ttlPct.toFixed(0)}%;background:var(--cyan)"></div></div>
        </div>

        <div class="insp-card">
          <div style="font-size:10px;color:var(--cyan);margin-bottom:6px;letter-spacing:0.8px;">
            STORICO RSSI PROBE REQUEST
          </div>
          <canvas id="sparklineCanvas" width="290" height="82" style="width:100%;height:82px;display:block;"></canvas>
        </div>
      `;
    }

    drawSparkline(item.rssi_storia || [item.rssi], kind === "ap" ? "#00ff9c" : "#38bdf8");
  }

  function drawSparkline(values, color) {
    const c = document.getElementById("sparklineCanvas");
    if (!c) return;
    const ctx = c.getContext("2d");
    const w = c.width;
    const h = c.height;
    ctx.clearRect(0, 0, w, h);

    const mapY = (rssi) => {
      const clamped = Math.max(-95, Math.min(-25, rssi));
      const t = (clamped - -95) / (-25 - -95); // 0 bottom .. 1 top
      return h - 10 - t * (h - 20);
    };

    // Soglie -40 e -60 dBm (bonus vicinanza)
    [-40, -60].forEach((thresh) => {
      const ty = mapY(thresh);
      ctx.strokeStyle = "rgba(255, 176, 32, 0.35)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(0, ty);
      ctx.lineTo(w, ty);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = "rgba(255, 176, 32, 0.7)";
      ctx.font = "9px monospace";
      ctx.fillText(`${thresh}`, 2, ty - 2);
    });

    if (!values.length) return;
    const stepX = values.length > 1 ? (w - 16) / (values.length - 1) : 0;

    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    values.forEach((v, idx) => {
      const x = 8 + idx * stepX;
      const y = mapY(v);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();

    values.forEach((v, idx) => {
      const x = 8 + idx * stepX;
      const y = mapY(v);
      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(x, y, 2.3, 0, Math.PI * 2);
      ctx.fill();
    });
  }

  // ---- Interazioni Mouse sul Radar ----
  function findBlipAt(clientX, clientY) {
    const rect = radarCanvas.getBoundingClientRect();
    const mx = clientX - rect.left;
    const my = clientY - rect.top;
    let best = null;
    let bestDist = Infinity;
    for (const b of state.blipsOnScreen) {
      const dist = Math.hypot(mx - b.x, my - b.y);
      if (dist <= b.r + 4 && dist < bestDist) {
        best = b;
        bestDist = dist;
      }
    }
    return { blip: best, mx, my };
  }

  radarCanvas.addEventListener("mousemove", (e) => {
    const { blip, mx, my } = findBlipAt(e.clientX, e.clientY);
    if (!blip) {
      tooltip.classList.add("hidden");
      radarCanvas.style.cursor = "crosshair";
      return;
    }
    radarCanvas.style.cursor = "pointer";
    const d = blip.data;
    if (blip.kind === "ap") {
      tooltip.innerHTML = `
        <div style="font-weight:700;color:${riskColor(d.risk, d.evil_twin_suspect)}">
          ${escapeHtml(d.ssid)} [${d.score}/10]
        </div>
        <div style="color:var(--text-muted);font-size:10px;">
          ${escapeHtml(d.bssid)}<br/>
          ${escapeHtml(d.auth)} • CH ${d.channel} • ${d.rssi} dBm
        </div>
      `;
    } else {
      tooltip.innerHTML = `
        <div style="font-weight:700;color:var(--cyan)">CLIENT ${escapeHtml(d.mac)}</div>
        <div style="color:var(--text-muted);font-size:10px;">
          ${escapeHtml(d.vendor)}<br/>
          CH ${d.channel} • ${d.rssi} dBm • ${d.randomizzato ? "Random" : "Reale"}
        </div>
      `;
    }
    tooltip.style.left = `${Math.min(radarCanvas.clientWidth - 190, mx + 14)}px`;
    tooltip.style.top = `${Math.max(10, my - 12)}px`;
    tooltip.classList.remove("hidden");
  });

  radarCanvas.addEventListener("mouseleave", () => tooltip.classList.add("hidden"));

  radarCanvas.addEventListener("click", (e) => {
    const { blip } = findBlipAt(e.clientX, e.clientY);
    if (blip) {
      lockTarget(blip.kind, blip.id);
    }
  });

  // ---- Event Listeners UI ----
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      state.activeTab = btn.dataset.tab;
      const map = { aps: "tabAps", devices: "tabDevices", events: "tabEvents" };
      document.getElementById(map[state.activeTab]).classList.add("active");
    });
  });

  document.querySelectorAll(".filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      state.riskFilter = pill.dataset.risk;
      if (state.snapshot) renderSnapshot(state.snapshot);
    });
  });

  dom.searchInput.addEventListener("input", (e) => {
    state.searchQuery = e.target.value.trim();
    if (state.snapshot) renderSnapshot(state.snapshot);
  });

  dom.clearLockBtn.addEventListener("click", clearLock);

  dom.btnLayoutChannel.addEventListener("click", () => {
    state.layoutMode = "channel";
    dom.btnLayoutChannel.classList.add("active");
    dom.btnLayoutTopology.classList.remove("active");
    dom.radarModeReadout.textContent = "MODE: CH SECTORS (1–13)";
  });

  dom.btnLayoutTopology.addEventListener("click", () => {
    state.layoutMode = "topology";
    dom.btnLayoutTopology.classList.add("active");
    dom.btnLayoutChannel.classList.remove("active");
    dom.radarModeReadout.textContent = "MODE: TOPOLOGY / SSID CLUSTER";
  });

  const bindToggle = (btn, key) => {
    btn.addEventListener("click", () => {
      state[key] = !state[key];
      btn.classList.toggle("active", state[key]);
    });
  };
  bindToggle(dom.toggleAps, "showAps");
  bindToggle(dom.toggleDevices, "showDevices");
  bindToggle(dom.toggleLabels, "showLabels");
  bindToggle(dom.toggleLinks, "showLinks");
  bindToggle(dom.togglePinPos, "pinPositions");

  dom.rssiRange.addEventListener("input", (e) => {
    state.minRssi = Number(e.target.value);
    dom.rssiRangeVal.textContent = `${state.minRssi} dBm`;
    dom.radarRangeReadout.textContent = `MIN RSSI: ${state.minRssi} dBm`;
    if (state.snapshot) renderSnapshot(state.snapshot);
  });

  dom.btnAudio.addEventListener("click", () => {
    state.audioEnabled = !state.audioEnabled;
    dom.btnAudio.textContent = state.audioEnabled ? "AUDIO: ON" : "AUDIO: OFF";
    if (state.audioEnabled) playTone(720, 0.09, "sine", 0.04);
  });

  // Selezione porta seriale ESP32
  dom.applyModeBtn.addEventListener("click", async () => {
    const port = dom.portSelect.value || "COM7";
    dom.applyModeBtn.disabled = true;
    const prevLabel = dom.applyModeBtn.textContent;
    dom.applyModeBtn.textContent = "...";
    try {
      const res = await fetch("/api/port", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ port }),
      });
      const data = await res.json();
      if (data.ok) {
        state.lockedTarget = null;
        state.smoothedRadius.clear();
        state.smoothedAngle.clear();
        state.prevAngleDelta.clear();
        state.pingMap.clear();
      }
    } catch (_) {
    } finally {
      dom.applyModeBtn.disabled = false;
      dom.applyModeBtn.textContent = prevLabel;
    }
  });

  // Carica porte seriali disponibili
  async function loadPorts() {
    try {
      const res = await fetch("/api/ports");
      const data = await res.json();
      dom.portSelect.innerHTML = (data.ports || []).map((p) => (
        `<option value="${escapeHtml(p.device)}">${escapeHtml(p.device)} (${escapeHtml(p.description.slice(0, 18))})</option>`
      )).join("");
    } catch (_) {
      dom.portSelect.innerHTML = `<option value="COM7">COM7</option>`;
    }
  }

  // Orologio HUD
  setInterval(() => {
    dom.hudClock.textContent = new Date().toLocaleTimeString("it-IT", { hour12: false });
  }, 1000);

  // Connessione SSE live stream
  function connectStream() {
    const es = new EventSource("/api/stream");
    es.onopen = () => {
      dom.connStatusPill.textContent = "LINK: LIVE SSE";
      dom.connStatusPill.className = "pill ok";
    };
    es.onmessage = (evt) => {
      try {
        const snap = JSON.parse(evt.data);
        renderSnapshot(snap);
      } catch (_) {}
    };
    es.onerror = () => {
      dom.connStatusPill.textContent = "LINK: RECONNECTING";
      dom.connStatusPill.className = "pill warn";
    };
  }

  loadPorts();
  connectStream();
  requestAnimationFrame(renderRadar);
})();
