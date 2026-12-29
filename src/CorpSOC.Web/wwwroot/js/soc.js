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

    // -------------------- TABS --------------------
    document.querySelectorAll('.tab-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
            btn.classList.add('active');
            activeTab = btn.getAttribute('data-tab');
            $('viewSiem').classList.toggle('hidden', activeTab !== 'siem');
            $('viewRules').classList.toggle('hidden', activeTab !== 'rules');
            $('viewFirewall').classList.toggle('hidden', activeTab !== 'firewall');
            refreshActiveTab();
        });
    });

    // ==================== ABA 1: SIEM UNIFICADO (RUST) ====================
    function buildSiemQuery() {
        const p = new URLSearchParams();
        p.set('windowMinutes', $('siemWindow').value || '1440');
        p.set('limit', '200');
        if ($('siemQuery').value.trim()) p.set('q', $('siemQuery').value.trim());
        if ($('siemKind').value) p.set('kind', $('siemKind').value);
        if ($('siemSource').value) p.set('source', $('siemSource').value);
        if ($('siemHost').value.trim()) p.set('host', $('siemHost').value.trim());
        if (Number($('siemSeverity').value) > 0) p.set('minSeverity', $('siemSeverity').value);
        return p.toString();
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
        el.innerHTML = alerts.slice(0, 12).map((a, idx) => {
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
                if (f === 'host') {
                    $('siemHost').value = v;
                } else {
                    $('siemQuery').value = `${f}:"${v}"`;
                }
                loadSiemOverview();
            });
        });
    }

    function renderSiemEvents(res) {
        const events = (res && res.events) || [];
        lastSiemEvents = events;
        $('siemEventsHint').textContent = `${res ? res.total : 0} encontrados (${events.length} exibidos · ${res ? res.took_ms : 0} ms)`;
        const tbody = $('siemEventsBody');
        if (events.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty">Nenhum evento encontrado.</td></tr>';
            return;
        }
        tbody.innerHTML = events.map((e, idx) => {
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
            $('sourceBadge').textContent = `RUST ENGINE v${data.health.version} · ONLINE`;
            $('statusBanner').classList.add('hidden');

            const st = data.stats;
            const hl = data.health;
            $('sKpiEvents').textContent = st.total_events;
            $('sKpiDocs').textContent = `${hl.indexed_docs} docs totais no Tantivy`;
            $('sKpiAlerts').textContent = st.total_alerts;
            $('sKpiRules').textContent = `${hl.active_rules} regras YAML ativas`;
            $('sKpiHosts').textContent = (st.by_host || []).length;
            $('sKpiSources').textContent = `${(st.by_source || []).length} fontes ativas`;

            const badOutcomes = (st.by_outcome || [])
                .filter((b) => ['blocked', 'failure', 'denied'].includes(b.key))
                .reduce((acc, b) => acc + b.count, 0);
            $('sKpiBad').textContent = badOutcomes;
            $('sKpiLatency').textContent = `${st.took_ms} ms`;
            $('sKpiUptime').textContent = `Uptime ${Math.floor(hl.uptime_secs / 60)}m · intervalo ${st.interval}`;
            $('sIntervalHint').textContent = `(bucket ${st.interval})`;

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
            $('statusBanner').className = 'banner banner-err';
            $('statusBanner').textContent = `Falha ao consultar /api/siem/overview: ${err.message}`;
        }
    }

    // ==================== ABA 2: REGRAS YAML ====================
    async function loadRules() {
        const grid = $('rulesGrid');
        try {
            const res = await fetch('/api/siem/rules', { cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();
            const rules = data.rules || [];
            $('rulesCountHint').textContent = `${rules.length} regras carregadas`;
            grid.innerHTML = rules.map((r) => {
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
        } catch (err) {
            grid.innerHTML = `<div class="empty">Não foi possível carregar regras do CorpSIEM Engine (${escapeHtml(err.message)}).</div>`;
        }
    }

    // ==================== ABA 3: FIREWALL LOCAL DIRETO ====================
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

        if (data.sourceMode === 'MISSING' || data.sourceMode === 'ERROR') {
            $('statusBanner').className = 'banner banner-warn';
            $('statusBanner').textContent = `${data.statusMessage} (Use "Demo Local" para testar sem arquivo local.)`;
        } else if (data.sourceMode === 'SIMULATED') {
            $('statusBanner').className = 'banner banner-warn';
            $('statusBanner').textContent = data.statusMessage;
        } else {
            $('statusBanner').classList.add('hidden');
        }

        $('alertsList').innerHTML = (data.alerts || []).length === 0
            ? '<div class="empty">Nenhum alerta local.</div>'
            : data.alerts.map((a) => `
                <div class="alert-card ${a.severity === 'HIGH' ? 'sev-high' : ''}">
                    <div>
                        <div class="alert-title">[${escapeHtml(a.severity)}] ${escapeHtml(a.title)}</div>
                        <div class="alert-meta">${escapeHtml(a.details)}</div>
                    </div>
                    <span class="badge badge-mitre">${escapeHtml(a.mitreTechnique)}</span>
                </div>`).join('');

        $('eventsBody').innerHTML = (data.recentEvents || []).length === 0
            ? '<tr><td colspan="8" class="empty">Sem eventos.</td></tr>'
            : data.recentEvents.map((e) => `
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
    }

    // -------------------- CONTROLES GERAIS --------------------
    function refreshActiveTab() {
        if (activeTab === 'siem') loadSiemOverview();
        else if (activeTab === 'rules') loadRules();
        else loadLocalFirewall();
    }

    function setupTimer() {
        if (timerId) clearInterval(timerId);
        const ms = Number($('refreshInterval').value);
        if (ms > 0) timerId = setInterval(refreshActiveTab, ms);
    }

    $('btnRefresh').addEventListener('click', refreshActiveTab);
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
            await loadSiemOverview();
        } catch (err) {
            alert(`Não foi possível injetar o cenário Demo no CorpSIEM Engine: ${err.message}`);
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

    setupTimer();
    refreshActiveTab();
})();
