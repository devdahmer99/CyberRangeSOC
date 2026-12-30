(() => {
    let activeTab = 'siem';
    let simulateLocalFw = false;
    let timerId = null;
    let lastSiemEvents = [];

    const $ = (id) => document.getElementById(id);

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function formatTime(iso) {
        if (!iso) return '-';
        const d = new Date(iso);
        return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('pt-BR');
    }

    function sevPill(sev) {
        const n = Number(sev || 0);
        if (n >= 10) return `<span class="pill-drop">${n} CRIT</span>`;
        if (n >= 7)  return `<span class="pill-drop">${n} HIGH</span>`;
        if (n >= 4)  return `<span class="pill-warn">${n} MED</span>`;
        return `<span class="pill-allow">${n} LOW</span>`;
    }

    function openModal(title, obj) {
        $('modalTitle').textContent = title;
        $('modalJson').textContent = JSON.stringify(obj, null, 2);
        $('eventModal').classList.remove('hidden');
    }

    $('btnCloseModal').addEventListener('click', () => $('eventModal').classList.add('hidden'));
    $('eventModal').addEventListener('click', (e) => {
        if (e.target === $('eventModal')) $('eventModal').classList.add('hidden');
    });

    const tabViews = {
        siem: 'viewSiem',
        ueba: 'viewUeba',
        agents: 'viewAgents',
        fim: 'viewFim',
        sca: 'viewSca',
        vulns: 'viewVulns',
        ar: 'viewAr',
        rules: 'viewRules',
        firewall: 'viewFirewall'
    };

    const pagerState = {
        siemEvents: { page: 1, size: 25 },
        ueba:       { page: 1, size: 15 },
        fim:        { page: 1, size: 25 },
        vulns:      { page: 1, size: 20 },
        ar:         { page: 1, size: 20 },
        rules:      { page: 1, size: 24 },
        fw:         { page: 1, size: 25 }
    };

    function paginate(items, st) {
        const total = items.length;
        const totalPages = Math.max(1, Math.ceil(total / st.size));
        if (st.page > totalPages) st.page = totalPages;
        if (st.page < 1) st.page = 1;
        const start = (st.page - 1) * st.size;
        return { slice: items.slice(start, start + st.size), start, total, totalPages };
    }

    function renderPager(containerId, st, total, onChange, sizes = [10, 20, 25, 50, 100]) {
        const el = $(containerId);
        if (!el) return;
        const totalPages = Math.max(1, Math.ceil(total / st.size));
        if (st.page > totalPages) st.page = totalPages;
        if (st.page < 1) st.page = 1;
        const from = total === 0 ? 0 : (st.page - 1) * st.size + 1;
        const to = Math.min(total, st.page * st.size);

        // Janela de paginas com reticencias
        const pages = [];
        for (let p = 1; p <= totalPages; p++) {
            if (p === 1 || p === totalPages || Math.abs(p - st.page) <= 1) {
                pages.push(p);
            } else if (pages[pages.length - 1] !== '...') {
                pages.push('...');
            }
        }
        const pageBtns = pages.map((p) => p === '...'
            ? '<span class="pager-ellipsis">…</span>'
            : `<button type="button" class="pager-btn ${p === st.page ? 'active' : ''}" data-pg="${p}">${p}</button>`
        ).join('');

        const sizeOpts = sizes.map((s) => `<option value="${s}" ${s === st.size ? 'selected' : ''}>${s} / pág</option>`).join('');

        el.innerHTML = `
            <div class="pager-info">
                <span>Mostrando <strong>${from}–${to}</strong> de <strong>${total}</strong></span>
                <select class="pager-size" data-pg-size title="Itens por página">${sizeOpts}</select>
            </div>
            <div class="pager-controls">
                <button type="button" class="pager-btn" data-pg="1" ${st.page <= 1 ? 'disabled' : ''} title="Primeira">&laquo;</button>
                <button type="button" class="pager-btn" data-pg="${st.page - 1}" ${st.page <= 1 ? 'disabled' : ''} title="Anterior">&lsaquo;</button>
                ${pageBtns}
                <button type="button" class="pager-btn" data-pg="${st.page + 1}" ${st.page >= totalPages ? 'disabled' : ''} title="Próxima">&rsaquo;</button>
                <button type="button" class="pager-btn" data-pg="${totalPages}" ${st.page >= totalPages ? 'disabled' : ''} title="Última">&raquo;</button>
            </div>`;

        el.querySelectorAll('[data-pg]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const next = Number(btn.getAttribute('data-pg'));
                if (!Number.isNaN(next) && next >= 1 && next <= totalPages && next !== st.page) {
                    st.page = next;
                    onChange();
                }
            });
        });
        const sel = el.querySelector('[data-pg-size]');
        if (sel) {
            sel.addEventListener('change', () => {
                st.size = Number(sel.value) || st.size;
                st.page = 1;
                onChange();
            });
        }
    }

    function switchTab(tab) {
        if (!tabViews[tab]) tab = 'siem';
        activeTab = tab;
        try { localStorage.setItem('corpsiem_active_tab', tab); } catch {}
        document.querySelectorAll('.tab-btn').forEach((b) => {
            b.classList.toggle('active', b.getAttribute('data-tab') === tab);
        });
        Object.entries(tabViews).forEach(([k, viewId]) => {
            $(viewId).classList.toggle('hidden', k !== tab);
        });
        refreshActiveTab();
    }

    document.querySelectorAll('.tab-btn').forEach((btn) => {
        btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
    });

    // ==================== ABA 1: SIEM & KILL-CHAIN ====================
    function buildSiemQuery() {
        const p = new URLSearchParams();
        p.set('windowMinutes', $('siemWindow').value || '1440');
        p.set('limit', '500');
        if ($('siemQuery').value.trim()) p.set('q', $('siemQuery').value.trim());
        if ($('siemKind').value) p.set('kind', $('siemKind').value);
        if ($('siemSource').value) p.set('source', $('siemSource').value);
        if ($('siemHost').value.trim()) p.set('host', $('siemHost').value.trim());
        if (Number($('siemSeverity').value) > 0) p.set('minSeverity', $('siemSeverity').value);
        return p.toString();
    }

    function renderIncidents(incObj) {
        const list = (incObj && incObj.incidents) || [];
        const el = $('siemIncidentsList');
        if (list.length === 0) {
            el.innerHTML = '<div class="empty">Nenhum incidente multi-estágio correlacionado na janela atual.</div>';
            return;
        }
        el.innerHTML = list.map((inc, idx) => {
            const tactics = (inc.tactics || []).map((t) => `<span class="badge badge-sim">${escapeHtml(t)}</span>`).join(' &rarr; ');
            const mitre = (inc.mitre_techniques || []).map((m) => `<span class="badge badge-mitre">${escapeHtml(m)}</span>`).join(' ');
            const canBlock = inc.primary_actor && !inc.primary_actor.startsWith('host:');
            const hostTarget = (inc.affected_hosts && inc.affected_hosts[0]) || 'APP01';
            const blockBtn = canBlock
                ? `<button class="btn btn-warn" type="button" data-ar-ip="${escapeHtml(inc.primary_actor)}" data-ar-host="${escapeHtml(hostTarget)}" data-ar-inc="${escapeHtml(inc.id)}">Bloquear IP (${escapeHtml(inc.primary_actor)})</button>`
                : '';
            const mitreParam = encodeURIComponent((inc.mitre_techniques || []).join(','));
            const caseUrl = `/Cases?newTitle=${encodeURIComponent(inc.title)}&severity=${inc.severity >= 12 ? 'Critical' : 'High'}&host=${encodeURIComponent(hostTarget)}&actor=${encodeURIComponent(inc.primary_actor || '')}&mitre=${mitreParam}&refId=${encodeURIComponent(inc.id || '')}`;
            return `
                <div class="alert-card sev-high" data-inc-idx="${idx}">
                    <div style="flex:1 1 520px;">
                        <div class="alert-title">
                            ${sevPill(inc.severity)} &nbsp; <span class="badge badge-err">RISCO ${inc.risk_score}/100</span> &nbsp;
                            ${escapeHtml(inc.title)}
                        </div>
                        <div class="alert-meta" style="margin-top:6px;">${tactics}</div>
                        <div class="alert-meta" style="margin-top:6px;">${escapeHtml(inc.summary)}</div>
                        <div class="alert-response">Regras correlacionadas: ${escapeHtml((inc.rules_triggered || []).join(' · '))}</div>
                    </div>
                    <div style="display:flex;flex-direction:column;gap:8px;align-items:flex-end;">
                        <div style="display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end;">${mitre}</div>
                        <div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;">
                            <a class="btn btn-primary" href="${caseUrl}" onclick="event.stopPropagation();" style="text-decoration:none;">Abrir Case</a>
                            ${blockBtn}
                        </div>
                    </div>
                </div>`;
        }).join('');

        el.querySelectorAll('[data-ar-ip]').forEach((btn) => {
            btn.addEventListener('click', (ev) => {
                ev.stopPropagation();
                $('arHost').value = btn.getAttribute('data-ar-host');
                $('arTargetIp').value = btn.getAttribute('data-ar-ip');
                $('arCommand').value = 'block_ip';
                $('arReason').value = `Contenção do incidente ${btn.getAttribute('data-ar-inc')}`;
                switchTab('ar');
            });
        });

        el.querySelectorAll('[data-inc-idx]').forEach((card) => {
            card.addEventListener('click', () => {
                const inc = list[Number(card.getAttribute('data-inc-idx'))];
                openModal(`Incidente Correlacionado ${inc.id}`, inc);
            });
        });
    }

    function renderSiemTimeline(buckets) {
        const el = $('siemTimeline');
        if (!buckets || buckets.length === 0) {
            el.innerHTML = '<div class="empty" style="width:100%;">Sem eventos indexados nesta janela.</div>';
            return;
        }
        const width = 620, height = 190, padBottom = 26, padTop = 10;
        const chartH = height - padBottom - padTop;
        const maxVal = Math.max(1, ...buckets.map((b) => b.events + b.alerts));
        const slot = width / buckets.length;
        const barW = Math.max(5, Math.min(22, slot - 3));

        const bars = buckets.map((b, i) => {
            const x = i * slot + (slot - barW) / 2;
            const totalH = ((b.events + b.alerts) / maxVal) * chartH;
            const alertH = (b.alerts / maxVal) * chartH;
            const evH = totalH - alertH;
            const yEv = padTop + (chartH - totalH);
            const yAl = yEv + evH;
            const d = new Date(b.ts);
            const lbl = Number.isNaN(d.getTime()) ? b.ts : d.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
            const showLabel = buckets.length <= 12 || i % Math.ceil(buckets.length / 8) === 0;
            const text = showLabel
                ? `<text x="${x + barW / 2}" y="${height - 8}" text-anchor="middle" fill="#8ea0c0" font-size="10">${escapeHtml(lbl)}</text>`
                : '';
            return `
                <g>
                    <title>${escapeHtml(lbl)} — Eventos: ${b.events}, Alertas: ${b.alerts}</title>
                    <rect x="${x}" y="${yEv}" width="${barW}" height="${Math.max(0, evH)}" fill="#3b82f6" rx="2" />
                    <rect x="${x}" y="${yAl}" width="${barW}" height="${Math.max(0, alertH)}" fill="#ef4444" rx="2" />
                    ${text}
                </g>`;
        }).join('');
        el.innerHTML = `<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">${bars}</svg>`;
    }

    function renderSiemAlerts(alerts) {
        const el = $('siemAlertsList');
        $('sAlertsHint').textContent = `${alerts.length} alertas recentes`;
        if (!alerts || alerts.length === 0) {
            el.innerHTML = '<div class="empty">Nenhum alerta disparado na janela atual.</div>';
            return;
        }
        el.innerHTML = alerts.slice(0, 14).map((a, idx) => {
            const mitre = (a.mitre || []).map((m) => `<span class="badge badge-mitre">${escapeHtml(m)}</span>`).join(' ');
            const resp = a.raw && a.raw.response ? `<div class="alert-response">Resposta recomendada: ${escapeHtml(a.raw.response)}</div>` : '';
            return `
                <div class="alert-card ${a.severity >= 8 ? 'sev-high' : ''}" data-alert-idx="${idx}">
                    <div>
                        <div class="alert-title">${sevPill(a.severity)} &nbsp; ${escapeHtml(a.rule_name || a.message)}</div>
                        <div class="alert-meta">
                            Host: <strong>${escapeHtml(a.host || '-')}</strong> &middot;
                            Origem: <strong>${escapeHtml(a.src_ip || a.user || '-')}</strong> &middot;
                            Regra: ${escapeHtml(a.rule_id || '-')} &middot;
                            ${escapeHtml(formatTime(a.timestamp))}
                        </div>
                        <div class="alert-meta">${escapeHtml(a.message)}</div>
                        ${resp}
                    </div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">${mitre}</div>
                </div>`;
        }).join('');

        el.querySelectorAll('[data-alert-idx]').forEach((card) => {
            card.addEventListener('click', () => {
                const a = alerts[Number(card.getAttribute('data-alert-idx'))];
                openModal(`Alerta ${a.rule_id || ''} — ${a.rule_name || ''}`, a);
            });
        });
    }

    function renderRankBox(containerId, items, queryField) {
        const el = $(containerId);
        if (!items || items.length === 0) {
            el.innerHTML = '<div class="empty">Sem dados na janela.</div>';
            return;
        }
        const max = Math.max(1, ...items.map((x) => x.count));
        el.innerHTML = items.slice(0, 8).map((x) => `
            <div class="rank-item" data-qfield="${escapeHtml(x.qField || queryField)}" data-qval="${escapeHtml(x.key)}">
                <div class="rank-top">
                    <span>${escapeHtml(x.label || x.key)}</span>
                    <span class="rank-counts">${x.count}</span>
                </div>
                <div class="rank-bar">
                    <div class="rank-bar-accent" style="width:${(x.count / max) * 100}%"></div>
                </div>
            </div>
        `).join('');

        el.querySelectorAll('.rank-item').forEach((row) => {
            row.addEventListener('click', () => {
                const f = row.getAttribute('data-qfield');
                const v = row.getAttribute('data-qval');
                if (f === 'host') $('siemHost').value = v;
                else $('siemQuery').value = `${f}:"${v}"`;
                loadSiemOverview();
            });
        });
    }

    function renderSiemEventsTable() {
        const tbody = $('siemEventsBody');
        const { slice, start, total } = paginate(lastSiemEvents, pagerState.siemEvents);
        if (slice.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty">Nenhum evento encontrado.</td></tr>';
            renderPager('siemEventsPager', pagerState.siemEvents, 0, renderSiemEventsTable);
            return;
        }
        tbody.innerHTML = slice.map((e, i) => {
            const idx = start + i;
            const catAct = [e.category, e.action, e.outcome].filter(Boolean).join(' / ');
            const actor = [e.src_ip, e.user].filter(Boolean).join(' · ') || '-';
            return `
                <tr data-ev-idx="${idx}">
                    <td style="white-space:nowrap;">${escapeHtml(formatTime(e.timestamp))}</td>
                    <td style="white-space:nowrap;">${sevPill(e.severity)}</td>
                    <td><span class="pill-src">${escapeHtml(e.source)}</span></td>
                    <td>${escapeHtml(e.host || '-')}</td>
                    <td>${escapeHtml(catAct || '-')}</td>
                    <td>${escapeHtml(actor)}</td>
                    <td class="msg-cell">${escapeHtml(e.message)}</td>
                </tr>`;
        }).join('');

        tbody.querySelectorAll('[data-ev-idx]').forEach((tr) => {
            tr.addEventListener('click', () => {
                const ev = lastSiemEvents[Number(tr.getAttribute('data-ev-idx'))];
                openModal(`Evento ${ev.source} (${ev.id})`, ev);
            });
        });
        renderPager('siemEventsPager', pagerState.siemEvents, total, renderSiemEventsTable);
    }

    function renderSiemEvents(res) {
        lastSiemEvents = (res && res.events) || [];
        $('siemEventsHint').textContent = `${res ? res.total : 0} encontrados (${lastSiemEvents.length} carregados · ${res ? res.took_ms : 0} ms)`;
        renderSiemEventsTable();
    }

    async function loadSiemOverview() {
        try {
            const res = await fetch(`/api/siem/overview?${buildSiemQuery()}`, { cache: 'no-store' });
            const data = await res.json();

            if (!data.engineOnline) {
                $('brandDot').classList.add('offline');
                $('sourceBadge').className = 'badge badge-err';
                $('sourceBadge').textContent = 'RUST ENGINE OFFLINE';
                $('statusBanner').className = 'banner banner-err';
                $('statusBanner').textContent = data.errorMessage;
                return;
            }

            $('brandDot').classList.remove('offline');
            $('sourceBadge').className = 'badge badge-real';
            $('sourceBadge').textContent = `RUST XDR v${data.health.version} · ONLINE`;
            $('statusBanner').classList.add('hidden');

            const st = data.stats;
            const hl = data.health;
            const incCount = (data.incidents && data.incidents.total) || 0;
            $('sKpiEvents').textContent = st.total_events;
            $('sKpiDocs').textContent = `${hl.indexed_docs} docs totais no Tantivy`;
            $('sKpiAlerts').textContent = `${st.total_alerts} (${incCount} inc)`;
            $('sKpiRules').textContent = `${hl.active_rules} regras YAML ativas`;
            $('sKpiHosts').textContent = `${hl.online_agents} / ${hl.registered_agents}`;
            $('sKpiSources').textContent = `${(st.by_source || []).length} fontes de telemetria`;

            const badOutcomes = (st.by_outcome || [])
                .filter((b) => ['blocked', 'failure', 'denied', 'vulnerable'].includes(b.key))
                .reduce((acc, b) => acc + b.count, 0);
            $('sKpiBad').textContent = hl.open_vulnerabilities;
            $('sKpiBadSub').textContent = `${badOutcomes} bloqueios / falhas`;
            $('sKpiLatency').textContent = `${st.took_ms} ms`;
            $('sKpiUptime').textContent = `Uptime ${Math.floor(hl.uptime_secs / 60)}m · bucket ${st.interval}`;
            $('sIntervalHint').textContent = `(bucket ${st.interval})`;

            renderIncidents(data.incidents);
            renderSiemAlerts((data.alerts && data.alerts.events) || []);
            renderSiemTimeline(st.timeline || []);

            const mitreAndRules = [
                ...(st.alerts_by_mitre || []).map((b) => ({ key: b.key, label: `MITRE ${b.key}`, count: b.count, qField: 'mitre' })),
                ...(st.alerts_by_rule || []).map((b) => ({ key: b.key, label: b.key, count: b.count, qField: 'rule_name' }))
            ];
            renderRankBox('siemMitre', mitreAndRules, 'mitre');

            const entities = [
                ...(st.by_host || []).map((b) => ({ key: b.key, label: `Host: ${b.key}`, count: b.count, qField: 'host' })),
                ...(st.top_src_ip || []).map((b) => ({ key: b.key, label: `IP: ${b.key}`, count: b.count, qField: 'src_ip' })),
                ...(st.top_users || []).map((b) => ({ key: b.key, label: `User: ${b.key}`, count: b.count, qField: 'user' }))
            ];
            renderRankBox('siemTopEntities', entities, 'src_ip');

            renderSiemEvents(data.events);
            $('lastUpdated').textContent = `Atualizado: ${new Date().toLocaleTimeString('pt-BR')}`;
        } catch (err) {
            $('brandDot').classList.add('offline');
            $('sourceBadge').className = 'badge badge-err';
            $('sourceBadge').textContent = 'ERRO DE CONEXÃO';
        }
    }

    // ==================== ABA 2: AGENTES XDR ====================
    async function loadAgents() {
        const grid = $('agentsGrid');
        try {
            const res = await fetch('/api/siem/agents', { cache: 'no-store' });
            const data = await res.json();
            const agents = data.agents || [];
            $('agentsCountHint').textContent = `${agents.length} agentes registrados`;
            if (agents.length === 0) {
                grid.innerHTML = '<div class="empty">Nenhum agente enviou heartbeat ainda. Rode Start-CorpSiemShipper.ps1 nas VMs ou clique em "+ Injetar Demo XDR".</div>';
                return;
            }
            grid.innerHTML = agents.map((a) => {
                const stBadge = a.status === 'online'
                    ? '<span class="badge badge-real">ONLINE</span>'
                    : (a.status === 'stale' ? '<span class="badge badge-sim">STALE</span>' : '<span class="badge badge-err">OFFLINE</span>');
                const ramPct = a.ram_total_mb ? Math.round((a.ram_used_mb || 0) * 100 / a.ram_total_mb) : 0;
                const scaBadge = a.sca_score != null
                    ? `<span class="badge ${a.sca_score >= 80 ? 'badge-real' : 'badge-sim'}">SCA ${a.sca_score}%</span>`
                    : '<span class="badge badge-neutral">SCA —</span>';
                const vulnBadge = a.vuln_count > 0
                    ? `<span class="badge badge-err">${a.vuln_count} CVEs</span>`
                    : '<span class="badge badge-real">0 CVEs</span>';
                const isoBadge = a.isolated
                    ? '<span class="badge badge-err" style="animation:pulse-iso 1.2s infinite;">ISOLADO</span>'
                    : '';
                const isoBtn = a.isolated
                    ? `<button class="btn btn-ghost btn-sm" type="button" onclick="window.__corpIso('${escapeHtml(a.host)}', false)">Liberar Host</button>`
                    : `<button class="btn btn-danger btn-sm" type="button" onclick="window.__corpIso('${escapeHtml(a.host)}', true)">Isolar Host</button>`;
                const forBtn = `<button class="btn btn-ghost btn-sm" type="button" onclick="window.__corpForensics('${escapeHtml(a.host)}')">Forense</button>`;
                const cpuPct = Math.min(100, Math.max(0, Math.round(Number(a.cpu_percent || 0))));
                const cpuCls = cpuPct >= 85 ? 'crit' : (cpuPct >= 60 ? 'warn' : 'ok');
                const ramCls = ramPct >= 85 ? 'crit' : (ramPct >= 65 ? 'warn' : '');
                return `
                    <div class="rule-card"${a.isolated ? ' style="border-color:rgba(248,81,73,.7);box-shadow:0 0 0 1px rgba(248,81,73,.25);"' : ''}>
                        <div class="rule-head">
                            <strong>${escapeHtml(a.host)} <span class="rule-id">(${escapeHtml(a.ip || '-')})</span></strong>
                            <span style="display:flex;gap:4px;align-items:center;">${isoBadge}${stBadge}</span>
                        </div>
                        <div class="rule-desc">${escapeHtml(a.os || '-')} &middot; Papel: <strong>${escapeHtml(a.role || '-')}</strong></div>
                        ${a.isolated ? `<div class="rule-id" style="color:#ff7b72;">Quarentena ativa${a.isolation_reason ? ': ' + escapeHtml(a.isolation_reason) : ''}</div>` : ''}
                        <div class="meter-group">
                            <div class="meter-row">
                                <span class="meter-label">CPU</span>
                                <div class="meter-track"><div class="meter-fill ${cpuCls}" style="width:${cpuPct}%"></div></div>
                                <span>${cpuPct}%</span>
                            </div>
                            <div class="meter-row">
                                <span class="meter-label">RAM</span>
                                <div class="meter-track"><div class="meter-fill ${ramCls}" style="width:${ramPct}%"></div></div>
                                <span>${ramPct}%</span>
                            </div>
                        </div>
                        <div class="rule-id" style="margin-top:4px;">RAM: ${a.ram_used_mb ?? 0}/${a.ram_total_mb ?? 0} MB &middot; Disco livre: ${a.disk_free_gb ?? 0} GB</div>
                        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">
                            ${scaBadge}
                            ${vulnBadge}
                            <span class="badge badge-mitre">FIM ${a.fim_tracked} itens</span>
                            <span class="badge badge-neutral">AR: ${a.active_response_enabled ? 'ON' : 'OFF'}</span>
                        </div>
                        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px;">
                            ${isoBtn}
                            ${forBtn}
                        </div>
                        <div class="rule-id" style="margin-top:4px;">Último heartbeat: ${escapeHtml(formatTime(a.last_seen))}</div>
                    </div>`;
            }).join('');
            loadForensics();
        } catch (err) {
            grid.innerHTML = `<div class="empty">Erro carregando agentes: ${escapeHtml(err.message)}</div>`;
        }
    }

    async function loadForensics() {
        const box = $('forensicsList');
        if (!box) return;
        try {
            const res = await fetch('/api/siem/forensics', { cache: 'no-store' });
            const data = await res.json();
            const tasks = data.tasks || [];
            if ($('forensicsCountHint')) $('forensicsCountHint').textContent = `${tasks.length} tarefas`;
            if (tasks.length === 0) {
                box.innerHTML = '<div class="empty">Nenhuma coleta forense executada ainda.</div>';
                return;
            }
            box.innerHTML = tasks.slice(0, 12).map((t) => {
                const badgeCls = t.status === 'completed' ? 'badge-real' : (t.status === 'failed' ? 'badge-err' : 'badge-sim');
                const summary = t.result ? JSON.stringify(t.result, null, 2).slice(0, 1200) : (t.error || 'Aguardando resposta do agente...');
                const caseBtn = t.status === 'completed'
                    ? `<button class="btn btn-ghost btn-sm" type="button" onclick='window.__corpForToCase(${JSON.stringify(t.host)}, ${JSON.stringify(t.id)}, ${JSON.stringify(t.action)})'>+ Criar Case</button>`
                    : '';
                return `
                    <div class="rule-card">
                        <div class="rule-head">
                            <strong>${escapeHtml(t.host)} &middot; ${escapeHtml(t.action)}</strong>
                            <span style="display:flex;gap:4px;align-items:center;">${caseBtn}<span class="badge ${badgeCls}">${escapeHtml(t.status.toUpperCase())}</span></span>
                        </div>
                        <div class="rule-id">${escapeHtml(t.id)} &middot; por ${escapeHtml(t.requested_by || '-')} &middot; ${escapeHtml(formatTime(t.updated_at))}${t.target ? ' &middot; alvo: ' + escapeHtml(t.target) : ''}</div>
                        <pre style="margin-top:6px;max-height:180px;overflow:auto;font-size:11px;background:rgba(0,0,0,.35);padding:6px;border-radius:6px;white-space:pre-wrap;">${escapeHtml(summary)}</pre>
                    </div>`;
            }).join('');
            window.__corpForensicsCache = tasks;
        } catch {
            box.innerHTML = '<div class="empty">Erro ao carregar tarefas forenses.</div>';
        }
    }

    window.__corpForToCase = async function (host, taskId, action) {
        const cache = window.__corpForensicsCache || [];
        const found = cache.find((x) => x.id === taskId);
        const fb = $('forensicsFeedback');
        const res = await fetch('/api/siem/forensics/to-case', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host, taskId, action, evidence: found?.result || {} })
        });
        const data = await res.json();
        if (fb) fb.innerHTML = res.ok
            ? `✅ Case <strong>${escapeHtml(data.caseNumber)}</strong> criado! <a href="/Cases/Detail?id=${data.id}" style="color:var(--accent);">Abrir Case</a>`
            : `❌ Erro ao criar case`;
    };

    window.__corpIso = async function (host, isolate) {
        const isDc = host.toUpperCase().includes('DC01');
        let confirmCritical = false;
        if (isolate && isDc) {
            if (!confirm(`ATENÇÃO CRÍTICA: ${host} parece ser Domain Controller! Isolar pode derrubar AD/DNS da rede. Deseja realmente continuar?`)) return;
            confirmCritical = true;
        }
        const reason = prompt(isolate ? `Motivo para ISOLAR ${host} (apenas canal do agente ficará liberado):` : `Motivo para LIBERAR ${host}:`, isolate ? 'Contenção de ameaça detectada no SIEM' : 'Incidente contido e analisado');
        if (reason === null) return;
        let ttlMinutes = 0;
        if (isolate) {
            const rawTtl = prompt('Dead-man switch (minutos até auto-liberar se perder contato; 0 = manter isolado manualmente):', '0');
            ttlMinutes = Math.max(0, parseInt(rawTtl || '0', 10) || 0);
        }
        const fb = $('forensicsFeedback');
        try {
            const res = await fetch('/api/siem/isolation', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host, isolate, reason, confirm_critical_host: confirmCritical, ttl_minutes: ttlMinutes })
            });
            const data = await res.json();
            if (fb) fb.textContent = res.ok ? `✅ Comando ${data.command} enfileirado para ${host}${ttlMinutes > 0 ? ' (TTL ' + ttlMinutes + ' min)' : ''}.` : `❌ ${data.error || 'Falha ao isolar'}`;
            loadAgents();
        } catch (err) {
            if (fb) fb.textContent = `❌ ${err.message}`;
        }
    };

    window.__corpForensics = function (host) {
        if ($('forHost')) $('forHost').value = host;
        if ($('forHost')) $('forHost').scrollIntoView({ behavior: 'smooth', block: 'center' });
    };

    if ($('btnRunForensics')) {
        $('btnRunForensics').addEventListener('click', async () => {
            const host = ($('forHost')?.value || '').trim();
            const action = $('forAction')?.value || 'collect_processes';
            const target = ($('forTarget')?.value || '').trim();
            const fb = $('forensicsFeedback');
            if (!host) {
                if (fb) fb.textContent = 'Informe o hostname do agente.';
                return;
            }
            const res = await fetch('/api/siem/forensics', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host, action, target: target || null, reason: 'Live Response CorpSOC' })
            });
            const data = await res.json();
            if (fb) fb.textContent = res.ok ? `✅ Tarefa ${data.id} (${action}) enviada para ${host}.` : `❌ ${data.error || 'Erro ao enfileirar tarefa'}`;
            loadForensics();
        });
    }
    if ($('btnRefreshForensics')) {
        $('btnRefreshForensics').addEventListener('click', loadForensics);
    }

    // ==================== ABA 3: FIM ====================
    let lastFimCache = [];
    function renderFimTable() {
        const tbody = $('fimBody');
        const q = ($('fimFilterInput')?.value || '').trim().toLowerCase();
        const filtered = q
            ? lastFimCache.filter((c) => `${c.host} ${c.change} ${c.item_type} ${c.path}`.toLowerCase().includes(q))
            : lastFimCache;
        $('fimCountHint').textContent = `${filtered.length} de ${lastFimCache.length} mudanças pós-baseline`;
        const { slice, total } = paginate(filtered, pagerState.fim);
        if (slice.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty">Nenhuma violação de integridade corresponde ao filtro.</td></tr>';
            renderPager('fimPager', pagerState.fim, 0, renderFimTable);
            return;
        }
        tbody.innerHTML = slice.map((c) => {
            const chPill = c.change === 'added'
                ? '<span class="pill-warn">ADDED</span>'
                : (c.change === 'deleted' ? '<span class="pill-drop">DELETED</span>' : '<span class="pill-drop">MODIFIED</span>');
            const oldH = c.old_sha256 ? c.old_sha256.slice(0, 12) : '—';
            const newH = c.new_sha256 ? c.new_sha256.slice(0, 12) : '—';
            return `
                <tr>
                    <td>${escapeHtml(formatTime(c.timestamp))}</td>
                    <td><strong>${escapeHtml(c.host)}</strong></td>
                    <td>${chPill}</td>
                    <td><span class="pill-src">${escapeHtml(c.item_type)}</span></td>
                    <td class="msg-cell">${escapeHtml(c.path)}</td>
                    <td><code>${escapeHtml(oldH)} &rarr; ${escapeHtml(newH)}</code></td>
                    <td>${sevPill(c.severity)}</td>
                </tr>`;
        }).join('');
        renderPager('fimPager', pagerState.fim, total, renderFimTable);
    }

    async function loadFim() {
        const tbody = $('fimBody');
        try {
            const res = await fetch('/api/siem/fim', { cache: 'no-store' });
            const data = await res.json();
            lastFimCache = data.changes || [];
            renderFimTable();
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty">Erro: ${escapeHtml(err.message)}</td></tr>`;
        }
    }

    // ==================== ABA 4: SCA ====================
    async function loadSca() {
        const box = $('scaContainer');
        try {
            const res = await fetch('/api/siem/sca', { cache: 'no-store' });
            const data = await res.json();
            const reports = data.reports || [];
            $('scaCountHint').textContent = `${reports.length} hosts avaliados`;
            if (reports.length === 0) {
                box.innerHTML = '<div class="empty">Nenhum relatório CIS/Hardening recebido ainda.</div>';
                return;
            }
            box.innerHTML = reports.map((r) => {
                const rows = (r.checks || []).map((c) => `
                    <tr>
                        <td>${c.passed ? '<span class="pill-allow">PASS</span>' : '<span class="pill-drop">FAIL</span>'}</td>
                        <td>${escapeHtml(c.id)}</td>
                        <td><strong>${escapeHtml(c.title)}</strong><div class="panel-hint">${escapeHtml(c.remediation || '')}</div></td>
                        <td>${escapeHtml(c.current_value || '-')}</td>
                        <td>${escapeHtml(c.expected_value || '-')}</td>
                    </tr>`).join('');
                return `
                    <div class="rule-card">
                        <div class="rule-head">
                            <div>
                                <strong style="font-size:15px;">${escapeHtml(r.host)}</strong> &mdash;
                                <span class="rule-desc">${escapeHtml(r.policy)}</span>
                            </div>
                            <span class="badge ${r.score_percent >= 80 ? 'badge-real' : 'badge-sim'}">
                                Compliance Score: ${r.score_percent}% (${r.passed_checks}/${r.total_checks})
                            </span>
                        </div>
                        <div class="table-wrap" style="max-height:320px;margin-top:8px;">
                            <table class="events-table">
                                <thead><tr><th>Status</th><th>ID</th><th>Controle &amp; Remediação</th><th>Atual</th><th>Esperado</th></tr></thead>
                                <tbody>${rows}</tbody>
                            </table>
                        </div>
                    </div>`;
            }).join('');
        } catch (err) {
            box.innerHTML = `<div class="empty">Erro: ${escapeHtml(err.message)}</div>`;
        }
    }

    // ==================== ABA 5: VULNERABILIDADES & PORTAS ====================
    let lastVulnsCache = [];
    function renderVulnsTable() {
        const tbody = $('vulnsBody');
        const q = ($('vulnFilterInput')?.value || '').trim().toLowerCase();
        const sevF = ($('vulnSevFilter')?.value || '').trim().toUpperCase();
        const filtered = lastVulnsCache.filter((v) => {
            if (sevF === 'KEV' && !v.kev) return false;
            if (sevF && sevF !== 'KEV' && String(v.severity || '').toUpperCase() !== sevF) return false;
            if (q && !`${v.host} ${v.cve} ${v.package_name} ${v.description}`.toLowerCase().includes(q)) return false;
            return true;
        });
        $('vulnsCountHint').textContent = `${filtered.length} de ${lastVulnsCache.length} vulnerabilidades`;
        const { slice, total } = paginate(filtered, pagerState.vulns);
        tbody.innerHTML = slice.length === 0
            ? '<tr><td colspan="6" class="empty">Nenhuma CVE encontrada com o filtro atual.</td></tr>'
            : slice.map((v) => `
                <tr>
                    <td><strong>${escapeHtml(v.host)}</strong></td>
                    <td><span class="pill-drop">${escapeHtml(v.cve)}</span></td>
                    <td>CVSS <strong>${v.cvss}</strong> (${escapeHtml(v.severity)}) ${v.kev ? '<span class="badge badge-err">CISA KEV</span>' : ''}</td>
                    <td>${escapeHtml(v.package_name)}</td>
                    <td><code>${escapeHtml(v.installed_version)} &lt; ${escapeHtml(v.fixed_version)}</code></td>
                    <td class="msg-cell">${escapeHtml(v.description)}<div class="alert-response">Fix: ${escapeHtml(v.remediation)}</div></td>
                </tr>`).join('');
        renderPager('vulnsPager', pagerState.vulns, total, renderVulnsTable);
    }

    async function loadVulns() {
        const tbody = $('vulnsBody');
        const portsGrid = $('inventoryPortsGrid');
        try {
            const [vRes, iRes, dRes] = await Promise.all([
                fetch('/api/siem/vulnerabilities', { cache: 'no-store' }),
                fetch('/api/siem/inventory', { cache: 'no-store' }),
                fetch('/api/siem/diagnostics', { cache: 'no-store' }).catch(() => null)
            ]);
            const vData = await vRes.json();
            const iData = await iRes.json();
            if (dRes && dRes.ok && $('cveCatalogBadge')) {
                const diag = await dRes.json();
                $('cveCatalogBadge').textContent = `Catálogo: ${diag.cve_catalog_total ?? '—'} CVEs`;
            }

            lastVulnsCache = vData.vulnerabilities || [];
            renderVulnsTable();

            const invs = iData.inventories || [];
            portsGrid.innerHTML = invs.length === 0
                ? '<div class="empty">Nenhum inventário Syscollector recebido.</div>'
                : invs.map((inv) => {
                    const ports = (inv.listening_ports || []).map((p) =>
                        `<span class="badge badge-mitre">${p.port}/${escapeHtml(p.protocol)} (${escapeHtml(p.process || '?')})</span>`
                    ).join(' ');
                    return `
                        <div class="rule-card">
                            <div class="rule-head">
                                <strong>${escapeHtml(inv.host)}</strong>
                                <span class="rule-id">${(inv.packages || []).length} pacotes &middot; ${(inv.hotfixes || []).length} KBs</span>
                            </div>
                            <div class="rule-desc">${escapeHtml(inv.os || '')}</div>
                            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">${ports || '<span class="panel-hint">Sem portas reportadas</span>'}</div>
                        </div>`;
                }).join('');
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty">Erro: ${escapeHtml(err.message)}</td></tr>`;
        }
    }

    // ==================== ABA 6: ACTIVE RESPONSE ====================
    let lastArCache = [];
    function renderArTable() {
        const tbody = $('arBody');
        const { slice, total } = paginate(lastArCache, pagerState.ar);
        if (slice.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty">Nenhuma ação enfileirada.</td></tr>';
            renderPager('arPager', pagerState.ar, 0, renderArTable);
            return;
        }
        tbody.innerHTML = slice.map((a) => {
            const btns = a.status === 'pending_approval'
                ? `<button class="btn btn-primary" data-ar-decide="${escapeHtml(a.id)}" data-approve="true">Aprovar</button>
                   <button class="btn btn-ghost" data-ar-decide="${escapeHtml(a.id)}" data-approve="false">Cancelar</button>`
                : '—';
            return `
                <tr>
                    <td>${escapeHtml(formatTime(a.created_at))}</td>
                    <td><strong>${escapeHtml(a.host)}</strong></td>
                    <td><span class="pill-src">${escapeHtml(a.command)}</span></td>
                    <td><code>${escapeHtml(a.target_ip)}</code></td>
                    <td><span class="badge badge-neutral">${escapeHtml(a.status)}</span></td>
                    <td class="msg-cell">${escapeHtml(a.reason)} ${a.agent_output ? '<div class="alert-response">' + escapeHtml(a.agent_output) + '</div>' : ''}</td>
                    <td>${btns}</td>
                </tr>`;
        }).join('');

        tbody.querySelectorAll('[data-ar-decide]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const id = btn.getAttribute('data-ar-decide');
                const approve = btn.getAttribute('data-approve') === 'true';
                await fetch(`/api/siem/active-response/${encodeURIComponent(id)}/decision`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ approve })
                });
                loadAr();
            });
        });
        renderPager('arPager', pagerState.ar, total, renderArTable);
    }

    async function loadAr() {
        const tbody = $('arBody');
        try {
            const res = await fetch('/api/siem/active-response', { cache: 'no-store' });
            const data = await res.json();
            lastArCache = data.actions || [];
            renderArTable();

            // Carrega Playbooks SOAR e historico
            const pbRes = await fetch('/api/siem/playbooks', { cache: 'no-store' });
            const pbData = await pbRes.json();
            const pbs = pbData.playbooks || [];
            const hist = pbData.history || [];
            if ($('pbCountHint')) $('pbCountHint').textContent = `${pbs.length} playbook(s) ativo(s)`;
            if ($('playbooksGrid')) {
                $('playbooksGrid').innerHTML = pbs.map((p) => `
                    <div class="rule-card">
                        <div class="rule-head">
                            <span class="rule-id">${escapeHtml(p.id)}</span>
                            <span class="badge ${p.enabled ? 'badge-real' : 'badge-neutral'}">${p.enabled ? 'ON' : 'OFF'}</span>
                        </div>
                        <strong>${escapeHtml(p.name)}</strong>
                        <div class="rule-id">Sev >= ${p.min_severity} · Ação: ${escapeHtml(p.action)} · Auto: ${p.auto_approve ? 'SIM' : 'Aprovação'}</div>
                    </div>`).join('');
            }
            if ($('pbHistoryBody')) {
                $('pbHistoryBody').innerHTML = hist.length === 0
                    ? '<tr><td colspan="6" class="empty">Nenhuma execução de playbook ainda.</td></tr>'
                    : hist.map((h) => `
                        <tr>
                            <td>${escapeHtml(formatTime(h.timestamp))}</td>
                            <td><code>${escapeHtml(h.playbook_id)}</code></td>
                            <td>${escapeHtml(h.alert_rule)}</td>
                            <td>${escapeHtml(h.host || '-')} / ${escapeHtml(h.target_ip || '-')}</td>
                            <td><span class="badge badge-neutral">${escapeHtml(h.status)}</span></td>
                            <td class="msg-cell">${escapeHtml(h.action_taken)}</td>
                        </tr>`).join('');
            }
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty">Erro: ${escapeHtml(err.message)}</td></tr>`;
        }
    }

    $('btnQueueAr').addEventListener('click', async () => {
        const host = $('arHost').value.trim();
        const target_ip = $('arTargetIp').value.trim();
        const command = $('arCommand').value;
        const reason = $('arReason').value.trim();
        if (!host || !target_ip) {
            $('arFeedback').textContent = 'Preencha o host agente e o IP alvo.';
            return;
        }
        const res = await fetch('/api/siem/active-response', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ host, command, target_ip, ttl_minutes: 15, reason, approved: true })
        });
        const body = await res.json();
        if (!res.ok) {
            $('arFeedback').textContent = `Bloqueado pelo Guardrail: ${body.error || res.status}`;
            $('arFeedback').style.color = '#f87171';
        } else {
            $('arFeedback').textContent = `Ação ${body.command} para ${body.target_ip} enfileirada para o agente ${body.host}!`;
            $('arFeedback').style.color = '#4ade80';
            loadAr();
        }
    });

    // ==================== ABA 7: REGRAS YAML, MITRE HEATMAP & IOCs ====================
    let lastRulesCache = [];
    function renderRulesGrid() {
        const grid = $('rulesGrid');
        const q = ($('rulesFilterInput')?.value || '').trim().toLowerCase();
        const filtered = q
            ? lastRulesCache.filter((r) => `${r.id} ${r.name} ${r.description || ''} ${(r.mitre || []).join(' ')}`.toLowerCase().includes(q))
            : lastRulesCache;
        const { slice, total } = paginate(filtered, pagerState.rules);
        $('rulesCountHint').textContent = `${total} de ${lastRulesCache.length} regras`;
        grid.innerHTML = slice.length === 0
            ? '<div class="empty">Nenhuma regra corresponde ao filtro.</div>'
            : slice.map((r) => {
                const mitre = (r.mitre || []).map((m) => `<span class="badge badge-mitre">${escapeHtml(m)}</span>`).join(' ');
                const th = r.threshold
                    ? `<div class="rule-id">Threshold: ${r.threshold.count} ${escapeHtml(r.threshold.distinct ? 'distintos(' + r.threshold.distinct + ')' : 'eventos')} por ${escapeHtml(r.threshold.group_by)} em ${r.threshold.window_secs}s</div>`
                    : '<div class="rule-id">Disparo imediato por evento</div>';
                return `
                    <div class="rule-card">
                        <div class="rule-head">
                            <span class="rule-id">${escapeHtml(r.id)}</span>
                            ${sevPill(r.severity)}
                        </div>
                        <strong>${escapeHtml(r.name)}</strong>
                        <div class="rule-desc">${escapeHtml(r.description || '')}</div>
                        ${th}
                        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px;">${mitre}</div>
                    </div>`;
            }).join('');
        renderPager('rulesPager', pagerState.rules, total, renderRulesGrid, [12, 24, 48, 96]);
    }

    async function loadRules() {
        const grid = $('rulesGrid');
        const iocsBody = $('iocsBody');
        const heatmap = $('mitreHeatmap');
        try {
            const [rRes, iRes, mRes] = await Promise.all([
                fetch('/api/siem/rules', { cache: 'no-store' }),
                fetch('/api/siem/iocs', { cache: 'no-store' }),
                fetch('/api/siem/mitre-matrix', { cache: 'no-store' })
            ]);
            const data = await rRes.json();
            lastRulesCache = data.rules || [];
            renderRulesGrid();

            const mData = await mRes.json();
            const techs = mData.techniques || [];
            if ($('mitreCountHint')) $('mitreCountHint').textContent = `${techs.length} técnicas cobertas`;
            if (heatmap) {
                heatmap.innerHTML = techs.length === 0
                    ? '<div class="empty">Nenhuma técnica MITRE mapeada.</div>'
                    : techs.map((t) => {
                        const cls = t.alert_count_7d >= 3 ? 'hot' : (t.alert_count_7d >= 1 ? 'warm' : 'covered');
                        return `
                            <div class="mitre-cell ${cls}" title="Regras: ${escapeHtml((t.rule_ids || []).join(', '))}">
                                <span class="mitre-code">${escapeHtml(t.technique)}</span>
                                <span class="mitre-meta">${t.rule_count} regra(s)</span>
                                <span class="mitre-meta">${t.alert_count_7d} alerta(s) / 7d</span>
                            </div>`;
                    }).join('');
            }

            const iData = await iRes.json();
            const iocs = iData.iocs || [];
            if ($('iocsCountHint')) $('iocsCountHint').textContent = `${iocs.length} IOCs ativos`;
            if (iocsBody) {
                iocsBody.innerHTML = iocs.length === 0
                    ? '<tr><td colspan="5" class="empty">Nenhum IOC carregado.</td></tr>'
                    : iocs.map((i) => `
                        <tr>
                            <td><span class="badge badge-sim">${escapeHtml(i.indicator_type)}</span></td>
                            <td><code>${escapeHtml(i.value)}</code></td>
                            <td class="msg-cell">${escapeHtml(i.threat || '')}</td>
                            <td>${(i.mitre || []).map((m) => `<span class="badge badge-mitre">${escapeHtml(m)}</span>`).join(' ')}</td>
                            <td>${sevPill(i.severity)}</td>
                        </tr>`).join('');
            }
        } catch (err) {
            grid.innerHTML = `<div class="empty">Erro ao carregar regras (${escapeHtml(err.message)}).</div>`;
        }
    }

    // ==================== ABA 8: FIREWALL LOCAL ====================
    function buildFwQuery() {
        const p = new URLSearchParams();
        if ($('fAction').value) p.set('action', $('fAction').value);
        if ($('fProtocol').value) p.set('protocol', $('fProtocol').value);
        if ($('fPath').value) p.set('path', $('fPath').value);
        if ($('fSrcIp').value.trim()) p.set('srcIp', $('fSrcIp').value.trim());
        if ($('fDstPort').value.trim()) p.set('dstPort', $('fDstPort').value.trim());
        if ($('fSearch').value.trim()) p.set('search', $('fSearch').value.trim());
        if (simulateLocalFw) p.set('simulate', 'true');
        p.set('limit', '200');
        return p.toString();
    }

    async function loadLocalFirewall() {
        const res = await fetch(`/api/firewall/snapshot?${buildFwQuery()}`, { cache: 'no-store' });
        const data = await res.json();
        $('kpiTotal').textContent = data.totalEvents;
        $('kpiDrop').textContent = data.dropCount;
        $('kpiDropRate').textContent = `${data.dropRatePercent}% do tráfego`;
        $('kpiAllow').textContent = data.allowCount;
        $('kpiSrcIps').textContent = data.uniqueSourceIps;
        $('kpiDstPorts').textContent = `${data.uniqueDestinationPorts} portas destino`;
        $('kpiAlerts').textContent = data.alerts.length;
        $('eventCountHint').textContent = `${data.recentEvents.length} exibidos`;

        $('alertsList').innerHTML = (data.alerts || []).length === 0
            ? '<div class="empty">Nenhum alerta local.</div>'
            : data.alerts.map((a) => `
                <div class="alert-card ${a.severity === 'HIGH' ? 'sev-high' : ''}">
                    <div><div class="alert-title">[${escapeHtml(a.severity)}] ${escapeHtml(a.title)}</div><div class="alert-meta">${escapeHtml(a.details)}</div></div>
                    <span class="badge badge-mitre">${escapeHtml(a.mitreTechnique)}</span>
                </div>`).join('');

        lastFwEvents = data.recentEvents || [];
        renderFwTable();
    }

    let lastFwEvents = [];
    function renderFwTable() {
        const { slice, total } = paginate(lastFwEvents, pagerState.fw);
        $('eventsBody').innerHTML = slice.length === 0
            ? '<tr><td colspan="8" class="empty">Sem eventos.</td></tr>'
            : slice.map((e) => `
                <tr>
                    <td>${escapeHtml(formatTime(e.timestamp))}</td>
                    <td>${e.action === 'DROP' ? '<span class="pill-drop">DROP</span>' : '<span class="pill-allow">ALLOW</span>'}</td>
                    <td>${escapeHtml(e.protocol)}</td>
                    <td>${escapeHtml(e.sourceIp)}:${escapeHtml(e.sourcePort)}</td>
                    <td>${escapeHtml(e.destinationIp)}:${escapeHtml(e.destinationPort)}</td>
                    <td>${escapeHtml(e.tcpFlags)}</td>
                    <td>${escapeHtml(e.size)}</td>
                    <td>${escapeHtml(e.path)}</td>
                </tr>`).join('');
        renderPager('fwPager', pagerState.fw, total, renderFwTable);
    }

    // ==================== ABA 2: UEBA v2 ====================
    let lastUebaUsers = [];
    function renderUebaTable() {
        const body = $('uebaBaselinesBody');
        if (!body) return;
        const { slice, total } = paginate(lastUebaUsers, pagerState.ueba);
        body.innerHTML = slice.length === 0
            ? '<tr><td colspan="4" class="empty">Nenhum baseline aprendido ainda.</td></tr>'
            : slice.map((u) => {
                const hrs = (u.known_hours || []).map((h) => `${String(h).padStart(2, '0')}h`).join(', ');
                return `
                    <tr>
                        <td><div class="user-cell"><span class="avatar">${escapeHtml((u.user || '?').slice(0, 2).toUpperCase())}</span><div><strong>${escapeHtml(u.user)}</strong>${hrs ? `<div class="panel-hint">Horas: ${escapeHtml(hrs)}</div>` : ''}</div></div></td>
                        <td><span class="badge badge-real">${u.auth_count}</span></td>
                        <td>${(u.known_hosts || []).map((h) => `<span class="badge badge-mitre">${escapeHtml(h)}</span>`).join(' ') || '—'}</td>
                        <td>${(u.known_ips || []).map((ip) => `<span class="badge badge-neutral">${escapeHtml(ip)}</span>`).join(' ') || '—'}</td>
                    </tr>`;
            }).join('');
        renderPager('uebaPager', pagerState.ueba, total, renderUebaTable);
    }

    async function loadUeba() {
        const body = $('uebaBaselinesBody');
        const alertsEl = $('uebaAlertsList');
        try {
            const win = $('siemWindow')?.value || '1440';
            const [bRes, aRes] = await Promise.all([
                fetch('/api/siem/ueba/baselines', { cache: 'no-store' }),
                fetch(`/api/siem/overview?source=ueba&kind=alert&windowMinutes=${win}&limit=50`, { cache: 'no-store' })
            ]);
            const bData = await bRes.json();
            lastUebaUsers = bData.users || [];
            if ($('uebaTrackedUsers')) $('uebaTrackedUsers').textContent = bData.tracked_users ?? lastUebaUsers.length;
            if ($('uebaTotalAuth')) $('uebaTotalAuth').textContent = bData.total_auth_observed ?? 0;
            if ($('uebaUsersHint')) $('uebaUsersHint').textContent = `${lastUebaUsers.length} perfis com baseline`;
            renderUebaTable();

            if (aRes.ok && alertsEl) {
                const ov = await aRes.json();
                const alerts = (ov.events && ov.events.events) || [];
                if ($('uebaAlertsCount')) $('uebaAlertsCount').textContent = alerts.length;
                if ($('uebaAlertsHint')) $('uebaAlertsHint').textContent = `${alerts.length} anomalias T1078`;
                alertsEl.innerHTML = alerts.length === 0
                    ? '<div class="empty">Nenhuma anomalia UEBA disparada na janela atual. Clique em "+ Demo XDR" para simular.</div>'
                    : alerts.map((a, idx) => `
                        <div class="alert-card sev-high" data-ueba-idx="${idx}">
                            <div>
                                <div class="alert-title">${sevPill(a.severity)} &nbsp; ${escapeHtml(a.rule_id || 'UEBA')} — ${escapeHtml(a.rule_name || a.message)}</div>
                                <div class="alert-meta">Usuário: <strong>${escapeHtml(a.user || '-')}</strong> &middot; Host: <strong>${escapeHtml(a.host || '-')}</strong> &middot; IP: <strong>${escapeHtml(a.src_ip || '-')}</strong> &middot; ${escapeHtml(formatTime(a.timestamp))}</div>
                                <div class="alert-meta">${escapeHtml(a.message)}</div>
                            </div>
                            <span class="badge badge-mitre">T1078</span>
                        </div>`).join('');
                alertsEl.querySelectorAll('[data-ueba-idx]').forEach((card) => {
                    card.addEventListener('click', () => openModal('Alerta UEBA', alerts[Number(card.getAttribute('data-ueba-idx'))]));
                });
            }
        } catch (err) {
            if (body) body.innerHTML = `<tr><td colspan="4" class="empty">Erro ao carregar UEBA: ${escapeHtml(err.message)}</td></tr>`;
        }
    }

    // -------------------- REFRESH & EVENTOS --------------------
    function refreshActiveTab() {
        if (activeTab === 'siem') loadSiemOverview();
        else if (activeTab === 'ueba') loadUeba();
        else if (activeTab === 'agents') loadAgents();
        else if (activeTab === 'fim') loadFim();
        else if (activeTab === 'sca') loadSca();
        else if (activeTab === 'vulns') loadVulns();
        else if (activeTab === 'ar') loadAr();
        else if (activeTab === 'rules') loadRules();
        else loadLocalFirewall();
    }

    function setupTimer() {
        if (timerId) clearInterval(timerId);
        const ms = Number($('refreshInterval').value);
        if (ms > 0) timerId = setInterval(refreshActiveTab, ms);
    }

    $('btnRefresh').addEventListener('click', refreshActiveTab);
    if ($('btnRefreshUeba')) $('btnRefreshUeba').addEventListener('click', loadUeba);
    if ($('fimFilterInput')) $('fimFilterInput').addEventListener('input', () => { pagerState.fim.page = 1; renderFimTable(); });
    if ($('vulnFilterInput')) $('vulnFilterInput').addEventListener('input', () => { pagerState.vulns.page = 1; renderVulnsTable(); });
    if ($('vulnSevFilter')) $('vulnSevFilter').addEventListener('change', () => { pagerState.vulns.page = 1; renderVulnsTable(); });
    if ($('rulesFilterInput')) $('rulesFilterInput').addEventListener('input', () => { pagerState.rules.page = 1; renderRulesGrid(); });

    if ($('btnReloadCves')) {
        $('btnReloadCves').addEventListener('click', async () => {
            const btn = $('btnReloadCves');
            btn.disabled = true;
            try {
                const res = await fetch('/api/siem/cves/reload', { method: 'POST' });
                const data = await res.json();
                if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
                if ($('cveCatalogBadge')) $('cveCatalogBadge').textContent = `Catálogo: ${data.cve_catalog_total} CVEs`;
                window.__corpToast?.(`Catálogo CVE recarregado: ${data.cve_catalog_total} CVEs ativas!`, 'ok');
                loadVulns();
            } catch (err) {
                window.__corpToast?.(`Erro ao recarregar CVEs: ${err.message}`, 'err');
            } finally {
                btn.disabled = false;
            }
        });
    }

    if ($('btnDiagnostics')) {
        $('btnDiagnostics').addEventListener('click', async () => {
            const modal = $('diagModal');
            const sum = $('diagSummary');
            const pre = $('diagJson');
            modal.classList.remove('hidden');
            sum.innerHTML = '';
            pre.textContent = 'Consultando diagnóstico do motor Rust...';
            try {
                const res = await fetch('/api/siem/diagnostics', { cache: 'no-store' });
                const d = await res.json();
                const hl = d.health || {};
                const ueba = d.ueba || {};
                sum.innerHTML = `
                    <div class="diag-stat"><div class="diag-stat-label">Versão Motor</div><div class="diag-stat-value">${escapeHtml(hl.version || '—')}</div></div>
                    <div class="diag-stat"><div class="diag-stat-label">Regras Ativas</div><div class="diag-stat-value">${hl.active_rules ?? 0}</div></div>
                    <div class="diag-stat"><div class="diag-stat-label">Catálogo CVE</div><div class="diag-stat-value">${d.cve_catalog_total ?? 0}</div></div>
                    <div class="diag-stat"><div class="diag-stat-label">Usuários UEBA</div><div class="diag-stat-value">${ueba.tracked_users ?? 0}</div></div>
                    <div class="diag-stat"><div class="diag-stat-label">Docs Tantivy</div><div class="diag-stat-value">${hl.indexed_docs ?? 0}</div></div>
                    <div class="diag-stat"><div class="diag-stat-label">Hosts Isolados</div><div class="diag-stat-value">${(d.isolated_hosts || []).length}</div></div>`;
                pre.textContent = JSON.stringify(d, null, 2);
            } catch (err) {
                pre.textContent = 'Erro ao obter diagnóstico: ' + err.message;
            }
        });
    }
    if ($('btnCloseDiagModal')) {
        $('btnCloseDiagModal').addEventListener('click', () => $('diagModal').classList.add('hidden'));
    }
    if ($('diagModal')) {
        $('diagModal').addEventListener('click', (e) => {
            if (e.target === $('diagModal')) $('diagModal').classList.add('hidden');
        });
    }
    $('refreshInterval').addEventListener('change', setupTimer);
    $('siemWindow').addEventListener('change', refreshActiveTab);

    $('btnSiemSearch').addEventListener('click', loadSiemOverview);
    $('siemQuery').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadSiemOverview(); });
    [$('siemKind'), $('siemSource'), $('siemSeverity')].forEach((el) => el.addEventListener('change', loadSiemOverview));

    $('btnSiemClear').addEventListener('click', () => {
        $('siemQuery').value = '';
        $('siemKind').value = '';
        $('siemSource').value = '';
        $('siemHost').value = '';
        $('siemSeverity').value = '0';
        loadSiemOverview();
    });

    $('btnSeedDemo').addEventListener('click', async () => {
        $('btnSeedDemo').disabled = true;
        try {
            const res = await fetch('/api/siem/demo-seed', { method: 'POST' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            refreshActiveTab();
        } catch (err) {
            alert(`Não foi possível injetar o cenário XDR Demo: ${err.message}`);
        } finally {
            $('btnSeedDemo').disabled = false;
        }
    });

    $('btnToggleSim').addEventListener('click', () => {
        simulateLocalFw = !simulateLocalFw;
        $('btnToggleSim').textContent = simulateLocalFw ? 'Demo Local: ON' : 'Demo Local: OFF';
        $('btnToggleSim').className = simulateLocalFw ? 'btn btn-warn' : 'btn btn-ghost';
        loadLocalFirewall();
    });

    $('btnExport').addEventListener('click', () => {
        window.location.href = `/api/firewall/export?${buildFwQuery()}`;
    });

    $('btnClearFilters').addEventListener('click', () => {
        ['fAction', 'fProtocol', 'fPath', 'fSrcIp', 'fDstPort', 'fSearch'].forEach((id) => { $(id).value = ''; });
        loadLocalFirewall();
    });
    ['fAction', 'fProtocol', 'fPath'].forEach((id) => $(id).addEventListener('change', loadLocalFirewall));

    document.querySelectorAll('.quick-hunt').forEach((btn) => {
        btn.addEventListener('click', () => {
            $('siemQuery').value = btn.getAttribute('data-hunt') || '';
            loadSiemOverview();
        });
    });

    function setupSse() {
        if (!window.EventSource) return;
        try {
            const es = new EventSource('/api/siem/stream');
            es.addEventListener('alert', () => {
                if (activeTab === 'siem') loadSiemOverview();
            });
        } catch {
            // fallback silencioso para polling
        }
    }

    let syncPollTimer = null;
    async function pollRuleSyncStatus(forceShow = false) {
        const banner = $('ruleSyncBanner');
        const textEl = $('ruleSyncText');
        const barEl = $('ruleSyncBar');
        if (!banner || !textEl || !barEl) return;

        try {
            const res = await fetch('/api/siem/sync-status', { cache: 'no-store' });
            if (!res.ok) return;
            const st = await res.json();

            if (st.isRunning || forceShow) {
                banner.classList.remove('hidden', 'done', 'error');
                textEl.textContent = st.message || 'Carregando regras...';
                barEl.style.width = `${st.percent || 20}%`;
            }

            if (st.isRunning) {
                if (!syncPollTimer) {
                    syncPollTimer = setInterval(() => pollRuleSyncStatus(true), 600);
                }
            } else {
                if (syncPollTimer) {
                    clearInterval(syncPollTimer);
                    syncPollTimer = null;
                }
                if (forceShow && st.phase === 'done') {
                    banner.classList.add('done');
                    barEl.style.width = '100%';
                    textEl.textContent = st.message || 'Regras carregadas!';
                    if (activeTab === 'rules') loadRules();
                    else loadSiemOverview();
                    setTimeout(() => banner.classList.add('hidden'), 4000);
                } else if (forceShow && st.phase === 'error') {
                    banner.classList.add('error');
                    textEl.textContent = st.message || 'Falha ao carregar regras.';
                    setTimeout(() => banner.classList.add('hidden'), 6000);
                }
            }
        } catch {
            // ignora erro temporario de rede
        }
    }

    const btnSync = $('btnSyncRules');
    if (btnSync) {
        btnSync.addEventListener('click', async () => {
            btnSync.disabled = true;
            try {
                await fetch('/api/siem/sync-rules', { method: 'POST' });
                await pollRuleSyncStatus(true);
            } finally {
                setTimeout(() => { btnSync.disabled = false; }, 1200);
            }
        });
    }

    setupTimer();
    setupSse();
    pollRuleSyncStatus(false);
    let savedTab = 'siem';
    try { savedTab = localStorage.getItem('corpsiem_active_tab') || 'siem'; } catch {}
    switchTab(tabViews[savedTab] ? savedTab : 'siem');
})();
