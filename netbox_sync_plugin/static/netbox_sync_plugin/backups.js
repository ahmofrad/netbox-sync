(() => {
  "use strict";

  const root = document.getElementById("ox-backups-root");
  if (!root) return;

  const dataEl = document.getElementById("ox-backups-data");
  let snapshot = {};
  try { snapshot = JSON.parse(dataEl?.textContent || "{}"); } catch (_) { snapshot = {}; }

  const isSuperuser = root.dataset.isSuperuser === "1";
  const statusUrl = root.dataset.statusUrl || "";
  const retryUrl = root.dataset.retryUrl || "";
  const csrfToken = root.dataset.csrf || "";

  let statusFilter = "attention";
  let modelFilter = "all";
  let siteFilter = "all";

  const el = (tag, attrs = {}, children = []) => {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    });
    children.forEach((child) => {
      if (child != null) node.append(child);
    });
    return node;
  };

  const badge = (status) => {
    const cls = status === "success" ? "nbx-pill--ok" : status === "never" ? "nbx-pill--warn" : "nbx-pill--err";
    return el("span", { class: `nbx-pill ${cls}` }, [
      el("span", { class: "nbx-dot", "aria-hidden": "true" }),
      document.createTextNode(status),
    ]);
  };

  const renderKpis = () => {
    const set = (id, val) => { const t = document.getElementById(id); if (t) t.textContent = val; };
    set("ox-kpi-pct", `${snapshot.coverage_pct ?? 0}%`);
    set("ox-kpi-ratio", `${snapshot.success ?? 0} / ${snapshot.total ?? 0}`);
    const bar = document.getElementById("ox-kpi-bar");
    if (bar) {
      bar.style.width = `${snapshot.coverage_pct ?? 0}%`;
      const wrap = bar.parentElement;
      wrap?.classList.toggle("ox-progress--warn", (snapshot.coverage_pct ?? 0) < 95 && (snapshot.coverage_pct ?? 0) >= 80);
      wrap?.classList.toggle("ox-progress--err", (snapshot.coverage_pct ?? 0) < 80);
    }
    set("ox-kpi-attention", String(snapshot.attention ?? 0));
    set("ox-kpi-failing", `${snapshot.no_connection ?? 0} failing`);
    set("ox-kpi-never", `${snapshot.never ?? 0} never`);
    const git = snapshot.git || {};
    set("ox-kpi-commits", git.available ? String(git.commits ?? 0) : "-");
    set("ox-kpi-git-sub", git.available ? `${git.tracked_files ?? 0} tracked configs · ${git.repo_size || "-"}` : "Git repo unavailable");
    set("ox-fetched-at", snapshot.fetched_at ? `Updated ${snapshot.fetched_at}` : "");
    set("ox-chip-att-cnt", String(snapshot.attention ?? 0));
    set("ox-chip-err-cnt", String(snapshot.no_connection ?? 0));
    set("ox-chip-nev-cnt", String(snapshot.never ?? 0));
    set("ox-chip-all-cnt", String(snapshot.total ?? 0));
    const svc = document.getElementById("ox-service-pill");
    if (svc) {
      svc.className = `nbx-pill ${snapshot.service_online ? "nbx-pill--ok" : "nbx-pill--err"}`;
      svc.textContent = snapshot.service_online ? "Oxidized: Online" : "Oxidized: Unreachable";
    }
  };

  const renderPlatforms = () => {
    const wrap = document.getElementById("ox-platforms");
    if (!wrap) return;
    wrap.replaceChildren();
    (snapshot.platforms || []).forEach((p) => {
      const progressCls = p.pct >= 95 ? "" : p.pct >= 80 ? " ox-progress--warn" : " ox-progress--err";
      const pillCls = p.pct >= 95 ? "nbx-pill--ok" : p.pct >= 80 ? "nbx-pill--warn" : "nbx-pill--err";
      const card = el("button", {
        type: "button",
        class: `ox-plat-card${modelFilter === p.key ? " is-active" : ""}`,
        onclick: () => {
          modelFilter = modelFilter === p.key ? "all" : p.key;
          if (modelFilter !== "all") statusFilter = "all";
          syncChips();
          renderPlatforms();
          renderTable();
        },
      }, [
        el("div", { class: "ox-plat-top" }, [
          el("span", { text: p.label }),
          el("span", { class: `nbx-pill ${pillCls}`, text: `${p.success} / ${p.total}` }),
        ]),
        el("div", { class: `ox-progress${progressCls}` }, [
          el("span", { style: `width:${p.pct}%` }),
        ]),
        el("div", { class: "ox-plat-meta" }, [
          el("span", { text: `${p.pct}%` }),
          el("span", { text: `${p.failing} failing` }),
          el("span", { text: `${p.never} never` }),
        ]),
      ]);
      wrap.append(card);
    });
  };

  const renderSites = () => {
    const sel = document.getElementById("ox-site-filter");
    const grid = document.getElementById("ox-site-grid");
    const sites = snapshot.sites || [];
    if (sel) {
      const prev = siteFilter;
      sel.replaceChildren(el("option", { value: "all", text: `All sites (${sites.length})` }));
      sites.forEach((s) => sel.append(el("option", { value: s.name, text: `${s.name} (${s.success}/${s.total})` })));
      sel.value = sites.some((s) => s.name === prev) ? prev : "all";
      siteFilter = sel.value;
    }
    if (!grid) return;
    grid.replaceChildren();
    sites.forEach((s) => {
      const stateCls = s.state === "error" ? " ox-site-tile--error" : s.state === "warn" ? " ox-site-tile--warn" : "";
      const activeCls = siteFilter === s.name ? " is-active" : "";
      const tile = el("button", {
        type: "button",
        class: `ox-site-tile${stateCls}${activeCls}`,
        onclick: () => {
          siteFilter = siteFilter === s.name ? "all" : s.name;
          if (sel) sel.value = siteFilter;
          if (siteFilter !== "all") statusFilter = "all";
          syncChips();
          renderSites();
          renderTable();
        },
      }, [
        el("strong", { text: s.name }),
        el("span", { class: "nbx-mono", text: `${s.success}/${s.total}` }),
      ]);
      grid.append(tile);
    });
  };

  const renderCommits = () => {
    const wrap = document.getElementById("ox-commit-list");
    if (!wrap) return;
    wrap.replaceChildren();
    const commits = snapshot.git?.recent_commits || [];
    if (!commits.length) {
      wrap.append(el("div", { class: "sync-empty", text: snapshot.git?.available ? "No Git commits yet." : "Git history unavailable." }));
      return;
    }
    commits.forEach((c) => {
      const isNode = c.label.includes("/");
      const href = isNode ? `/oxidized/node/version?node_full=${encodeURIComponent(c.label)}` : "/oxidized/";
      wrap.append(el("div", { class: "ox-commit-item" }, [
        el("div", { style: "min-width:0;" }, [
          el("div", { style: "display:flex; align-items:center; gap:0.45rem;" }, [
            el("span", { class: "ox-commit-hash", text: c.hash }),
            el("strong", { style: "overflow:hidden; text-overflow:ellipsis; white-space:nowrap;", text: c.label }),
          ]),
          el("div", { style: "font-size:0.72rem; color:var(--nbx-muted);", text: c.relative_time }),
        ]),
        el("a", { class: "nbx-btn nbx-btn--sm", href, target: "_blank", rel: "noopener noreferrer", text: "History" }),
      ]));
    });
  };

  const syncChips = () => {
    document.querySelectorAll(".ox-chip[data-ox-status]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.oxStatus === statusFilter);
    });
  };

  const renderTable = () => {
    const tbody = document.getElementById("ox-node-tbody");
    if (!tbody) return;
    const q = (document.getElementById("ox-search")?.value || "").trim().toLowerCase();
    const rows = (snapshot.nodes || []).filter((n) => {
      if (statusFilter === "attention" && n.status === "success") return false;
      if (statusFilter === "no_connection" && n.status !== "no_connection") return false;
      if (statusFilter === "never" && n.status !== "never") return false;
      if (modelFilter !== "all" && n.model !== modelFilter) return false;
      if (siteFilter !== "all" && n.group !== siteFilter) return false;
      if (q && !`${n.name} ${n.ip} ${n.group} ${n.model}`.toLowerCase().includes(q)) return false;
      return true;
    });
    tbody.replaceChildren();
    if (!rows.length) {
      const td = el("td", { colspan: "7", style: "text-align:center; color:var(--nbx-muted); padding:1.4rem;", text: "No matching backup nodes." });
      tbody.append(el("tr", {}, [td]));
      return;
    }
    rows.forEach((n) => {
      const nameCell = n.device_id
        ? el("a", { href: `/dcim/devices/${n.device_id}/`, text: n.name })
        : el("strong", { text: n.name });
      const actions = [];
      if (isSuperuser && retryUrl) {
        const form = el("form", { method: "post", action: retryUrl, style: "display:inline;" }, [
          el("input", { type: "hidden", name: "csrfmiddlewaretoken", value: csrfToken }),
          el("input", { type: "hidden", name: "node_name", value: n.name }),
          el("button", { type: "submit", class: "nbx-btn nbx-btn--sm", text: "Retry" }),
        ]);
        actions.push(form);
      }
      actions.push(el("a", {
        class: "nbx-btn nbx-btn--sm",
        href: `/oxidized/node/fetch/${encodeURIComponent(n.group)}/${encodeURIComponent(n.name)}`,
        target: "_blank", rel: "noopener noreferrer", text: "Config",
      }));
      actions.push(el("a", {
        class: "nbx-btn nbx-btn--sm",
        href: `/oxidized/node/version?node_full=${encodeURIComponent(n.node_full)}`,
        target: "_blank", rel: "noopener noreferrer", text: "History",
      }));

      tbody.append(el("tr", {}, [
        el("td", {}, [badge(n.status)]),
        el("td", {}, [nameCell]),
        el("td", { text: n.group }),
        el("td", {}, [el("span", { class: "nbx-mono", text: n.model })]),
        el("td", { class: "nbx-mono", text: n.ip || "-" }),
        el("td", { class: "nbx-mono", style: "font-size:0.74rem; color:var(--nbx-muted);", text: n.time }),
        el("td", {}, [el("div", { class: "ox-row-actions" }, actions)]),
      ]));
    });
  };

  const renderAll = () => {
    renderKpis();
    renderPlatforms();
    renderSites();
    renderCommits();
    syncChips();
    renderTable();
  };

  document.querySelectorAll(".ox-chip[data-ox-status]").forEach((btn) => {
    btn.addEventListener("click", () => {
      statusFilter = btn.dataset.oxStatus;
      syncChips();
      renderTable();
    });
  });
  document.getElementById("ox-clear-filters")?.addEventListener("click", () => {
    statusFilter = "all";
    modelFilter = "all";
    siteFilter = "all";
    const s = document.getElementById("ox-search"); if (s) s.value = "";
    const sf = document.getElementById("ox-site-filter"); if (sf) sf.value = "all";
    renderAll();
  });
  document.getElementById("ox-search")?.addEventListener("input", renderTable);
  document.getElementById("ox-site-filter")?.addEventListener("change", (e) => {
    siteFilter = e.target.value;
    renderSites();
    renderTable();
  });

  renderAll();

  if (statusUrl) {
    setInterval(async () => {
      try {
        const res = await fetch(statusUrl, { credentials: "same-origin", headers: { Accept: "application/json" } });
        if (res.ok) {
          snapshot = await res.json();
          renderAll();
        }
      } catch (_) {
        /* keep last rendered snapshot on transient error */
      }
    }, 30000);
  }
})();
