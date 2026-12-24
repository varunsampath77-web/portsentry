(() => {
  const TRAP_PORTS = [21, 23, 8081, 8888, 9999];
  const SCAN_THRESHOLD_PORTS = 5;
  const SCAN_WINDOW_SECONDS = 10;

  // Real sample rows from portsentry_log.csv
  const SAMPLE_CSV_ROWS = [
    {
      timestamp: "2026-08-07 22:50:49",
      ip: "2401:4900:ccb6:68ea::59",
      ports: "5830,8903,8880,13619,3094,6458",
      method: "Rate Detection"
    },
    {
      timestamp: "2026-08-07 22:50:49",
      ip: "10.42.12.202",
      ports: "4033,11459,6661,2918,12120,10424",
      method: "Rate Detection"
    },
    {
      timestamp: "2026-08-07 22:53:10",
      ip: "127.0.0.1",
      ports: "8081",
      method: "Trap Port"
    },
    {
      timestamp: "2026-08-07 22:53:43",
      ip: "127.0.0.1",
      ports: "8081",
      method: "Trap Port"
    },
    {
      timestamp: "2026-08-07 22:54:57",
      ip: "2603:1063:2001:1938::365:ff1",
      ports: "13573,13558,13561,13562,13563,13564,13567",
      method: "Rate Detection"
    }
  ];

  // Simulator State
  const activity = new Map(); // ip -> Array<{ port: number, ts: number }>
  const alreadyFlagged = new Set();
  const simEvents = [];
  let totalAlerts = 0;

  // DOM Elements
  const simConsole = document.getElementById("sim-console");
  const simCsvBody = document.getElementById("sim-csv-body");
  const simEventCount = document.getElementById("sim-event-count");
  const trackerList = document.getElementById("tracker-list");
  const heroLastEvent = document.getElementById("hero-last-event");
  const heroRateCount = document.getElementById("hero-rate-count");
  const inspectorBody = document.getElementById("inspector-body");
  const logSearch = document.getElementById("log-search");

  let inspectorRows = [...SAMPLE_CSV_ROWS];
  let activeMethodFilter = "all";

  function formatTimestamp(date = new Date()) {
    const pad = (n) => String(n).padStart(2, "0");
    return (
      `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ` +
      `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
    );
  }

  function appendConsole(text, type = "info") {
    const line = document.createElement("div");
    line.className = `console-line ${type}`;
    line.textContent = text;
    simConsole.appendChild(line);
    simConsole.scrollTop = simConsole.scrollHeight;
  }

  function initConsole() {
    simConsole.innerHTML = "";
    appendConsole("[*] PortSentry starting...");
    appendConsole("[*] Logging to portsentry_log.csv");
    TRAP_PORTS.forEach((p) => appendConsole(`[*] Trap listening on port ${p}`));
    appendConsole("[*] Rate-based scan detector running...");
  }

  function renderSimCsv() {
    simEventCount.textContent = `${simEvents.length} event${simEvents.length === 1 ? "" : "s"} logged`;
    if (simEvents.length === 0) {
      simCsvBody.innerHTML = `
        <tr class="empty-row">
          <td colspan="4">Trigger a scenario or click a trap port to generate live CSV rows.</td>
        </tr>`;
      return;
    }

    simCsvBody.innerHTML = simEvents
      .slice()
      .reverse()
      .map((ev) => {
        const badgeClass = ev.method === "Trap Port" ? "trap" : "rate";
        return `
          <tr>
            <td>${escapeHtml(ev.timestamp)}</td>
            <td>${escapeHtml(ev.ip)}</td>
            <td>${escapeHtml(String(ev.ports))}</td>
            <td><span class="method-badge ${badgeClass}">${escapeHtml(ev.method)}</span></td>
          </tr>`;
      })
      .join("");
  }

  function recordDetection(ip, ports, method) {
    const timestamp = formatTimestamp();
    simEvents.push({ timestamp, ip, ports: String(ports), method });
    totalAlerts += 1;
    heroRateCount.textContent = `${totalAlerts} ALERT${totalAlerts === 1 ? "" : "S"}`;
    renderSimCsv();
  }

  function pruneAndRenderTracker() {
    const now = Date.now() / 1000;
    for (const [ip, events] of activity.entries()) {
      const recent = events.filter((e) => now - e.ts <= SCAN_WINDOW_SECONDS);
      if (recent.length === 0) {
        activity.delete(ip);
      } else {
        activity.set(ip, recent);
      }
    }

    if (activity.size === 0) {
      trackerList.innerHTML =
        '<div class="tracker-empty">No active remote IPs in the current 10-second window.</div>';
      return;
    }

    const items = [];
    for (const [ip, events] of activity.entries()) {
      const distinct = new Set(events.map((e) => e.port));
      const count = distinct.size;
      const pct = Math.min(100, Math.round((count / SCAN_THRESHOLD_PORTS) * 100));
      const flagged = alreadyFlagged.has(ip);
      items.push(`
        <div class="tracker-item">
          <div class="tracker-top">
            <span>${escapeHtml(ip)}</span>
            <span>${count}/${SCAN_THRESHOLD_PORTS} ports ${flagged ? "(FLAGGED)" : ""}</span>
          </div>
          <div class="tracker-bar">
            <div class="tracker-fill ${flagged ? "flagged" : ""}" style="width: ${pct}%"></div>
          </div>
        </div>`);
    }
    trackerList.innerHTML = items.join("");
  }

  function processProbe(ip, port, note = "") {
    const now = Date.now() / 1000;
    const cleanIp = ip.trim() || "127.0.0.1";
    const portNum = Number(port);

    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      appendConsole(`[!] Invalid port: ${port}`, "info");
      return;
    }

    // 1. Check Trap Port engine
    if (TRAP_PORTS.includes(portNum)) {
      appendConsole(
        `[ALERT] Connection attempt to trap port ${portNum} from ${cleanIp}`,
        "alert-trap"
      );
      recordDetection(cleanIp, portNum, "Trap Port");
      pulseHeroPort(portNum, cleanIp);
    }

    // 2. Check Rate-Based Detection engine
    const list = activity.get(cleanIp) || [];
    list.push({ port: portNum, ts: now });
    const recent = list.filter((e) => now - e.ts <= SCAN_WINDOW_SECONDS);
    activity.set(cleanIp, recent);

    const distinctPorts = new Set(recent.map((e) => e.port));
    if (distinctPorts.size >= SCAN_THRESHOLD_PORTS && !alreadyFlagged.has(cleanIp)) {
      const portCsv = Array.from(distinctPorts).join(",");
      appendConsole(
        `[ALERT] Possible port scan from ${cleanIp}: ${distinctPorts.size} ports in ${SCAN_WINDOW_SECONDS}s${note ? ` (${note})` : ""}`,
        "alert-rate"
      );
      recordDetection(cleanIp, portCsv, "Rate Detection");
      alreadyFlagged.add(cleanIp);
    }

    pruneAndRenderTracker();
  }

  function pulseHeroPort(portNum, ip) {
    const btn = document.querySelector(`.port-node[data-port="${portNum}"]`);
    if (btn) {
      btn.classList.add("triggered");
      const stateEl = btn.querySelector(".port-state");
      if (stateEl) stateEl.textContent = "TRIGGERED";
      setTimeout(() => {
        btn.classList.remove("triggered");
        if (stateEl) stateEl.textContent = "ARMED";
      }, 1500);
    }
    heroLastEvent.innerHTML = `<span class="mono-muted">Last trap hit: <strong>:${portNum}</strong> from <code>${escapeHtml(ip)}</code> at ${formatTimestamp()}</span>`;
  }

  // Hero port matrix clicks
  document.querySelectorAll(".port-node[data-port]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const port = Number(btn.dataset.port);
      processProbe("127.0.0.1", port);
    });
  });

  // Scenario buttons
  document.getElementById("btn-sim-trap").addEventListener("click", () => {
    processProbe("127.0.0.1", 8081);
  });

  document.getElementById("btn-sim-nmap").addEventListener("click", () => {
    const scanIp = "10.42.12.202";
    alreadyFlagged.delete(scanIp);
    activity.delete(scanIp);
    const ports = [22, 80, 443, 3306, 4033, 6661, 8080, 10424];
    appendConsole(`[*] Incoming sweep detected from ${scanIp}...`);
    ports.forEach((p, idx) => {
      setTimeout(() => processProbe(scanIp, p), idx * 180);
    });
  });

  document.getElementById("btn-sim-burst").addEventListener("click", () => {
    const syncIp = "2603:1063:2001:1938::365:ff1";
    alreadyFlagged.delete(syncIp);
    activity.delete(syncIp);
    const ephemeralPorts = [13558, 13561, 13562, 13563, 13564, 13567];
    appendConsole(`[*] Simulating bursty cloud-sync traffic from ${syncIp}...`);
    ephemeralPorts.forEach((p, idx) => {
      setTimeout(() => processProbe(syncIp, p, "known false-positive demo"), idx * 140);
    });
  });

  // Custom probe form
  document.getElementById("custom-probe-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const ip = document.getElementById("probe-ip").value;
    const port = document.getElementById("probe-port").value;
    processProbe(ip, port);
  });

  document.getElementById("btn-reset-sim").addEventListener("click", () => {
    activity.clear();
    alreadyFlagged.clear();
    simEvents.length = 0;
    totalAlerts = 0;
    heroRateCount.textContent = "0 ALERTS";
    heroLastEvent.innerHTML = '<span class="mono-muted">Waiting for probe event...</span>';
    initConsole();
    renderSimCsv();
    pruneAndRenderTracker();
  });

  // Download generated CSV
  document.getElementById("btn-download-csv").addEventListener("click", () => {
    const header = "Timestamp,Source IP,Port,Detection Method";
    const rows = simEvents.map((ev) => {
      const portField = String(ev.ports).includes(",") ? `"${ev.ports}"` : ev.ports;
      return `${ev.timestamp},${ev.ip},${portField},${ev.method}`;
    });
    const csvContent = [header, ...rows].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "portsentry_log.csv";
    a.click();
    URL.revokeObjectURL(url);
  });

  // Architecture tabs
  document.querySelectorAll(".arch-tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.dataset.tab;
      document.querySelectorAll(".arch-tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");

      document.querySelectorAll(".arch-panel").forEach((panel) => {
        const match = panel.id === `panel-${target}`;
        panel.classList.toggle("active", match);
        panel.hidden = !match;
      });
    });
  });

  // CSV Log Inspector
  function renderInspector() {
    const query = logSearch.value.trim().toLowerCase();
    const filtered = inspectorRows.filter((row) => {
      const matchesMethod = activeMethodFilter === "all" || row.method === activeMethodFilter;
      const matchesQuery =
        !query ||
        row.ip.toLowerCase().includes(query) ||
        row.ports.toLowerCase().includes(query) ||
        row.method.toLowerCase().includes(query);
      return matchesMethod && matchesQuery;
    });

    if (filtered.length === 0) {
      inspectorBody.innerHTML = `
        <tr class="empty-row">
          <td colspan="4">No matching log entries found.</td>
        </tr>`;
      return;
    }

    inspectorBody.innerHTML = filtered
      .map((row) => {
        const badgeClass = row.method === "Trap Port" ? "trap" : "rate";
        return `
          <tr>
            <td>${escapeHtml(row.timestamp)}</td>
            <td>${escapeHtml(row.ip)}</td>
            <td>${escapeHtml(row.ports)}</td>
            <td><span class="method-badge ${badgeClass}">${escapeHtml(row.method)}</span></td>
          </tr>`;
      })
      .join("");
  }

  function parseCsvLine(line) {
    const fields = [];
    let current = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (ch === "," && !inQuotes) {
        fields.push(current.trim());
        current = "";
      } else {
        current += ch;
      }
    }
    fields.push(current.trim());
    return fields;
  }

  document.getElementById("csv-file-input").addEventListener("change", (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || "");
      const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
      const parsed = [];
      lines.forEach((line, idx) => {
        const cols = parseCsvLine(line);
        if (idx === 0 && cols[0].toLowerCase() === "timestamp") return;
        if (cols.length >= 4) {
          parsed.push({
            timestamp: cols[0],
            ip: cols[1],
            ports: cols[2],
            method: cols[3]
          });
        }
      });
      if (parsed.length > 0) {
        inspectorRows = parsed;
        renderInspector();
      }
    };
    reader.readAsText(file);
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeMethodFilter = btn.dataset.filter;
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      renderInspector();
    });
  });

  logSearch.addEventListener("input", renderInspector);

  // Copy command buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.dataset.copy;
      const codeEl = document.getElementById(targetId);
      if (!codeEl) return;
      try {
        await navigator.clipboard.writeText(codeEl.textContent || "");
        const prev = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = prev;
        }, 1400);
      } catch {
        btn.textContent = "Copy";
      }
    });
  });

  // Mobile menu toggle
  const mobileBtn = document.getElementById("mobile-menu-btn");
  const navLinks = document.querySelector(".nav-links");
  mobileBtn.addEventListener("click", () => {
    const isOpen = navLinks.classList.toggle("open");
    mobileBtn.setAttribute("aria-expanded", String(isOpen));
  });

  navLinks.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      navLinks.classList.remove("open");
      mobileBtn.setAttribute("aria-expanded", "false");
    });
  });

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Initialize
  initConsole();
  renderSimCsv();
  renderInspector();
  setInterval(pruneAndRenderTracker, 1000);
})();
