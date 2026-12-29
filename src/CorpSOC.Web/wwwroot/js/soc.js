(() => {
    let simulateMode = false;
    let timerId = null;

    const $ = (id) => document.getElementById(id);

    const els = {
        sourceBadge: $('sourceBadge'),
        statusBanner: $('statusBanner'),
        refreshInterval: $('refreshInterval'),
        btnToggleSim: $('btnToggleSim'),
        btnRefresh: $('btnRefresh'),
        btnExport: $('btnExport'),
        btnClearFilters: $('btnClearFilters'),
        kpiTotal: $('kpiTotal'),
        kpiDrop: $('kpiDrop'),
        kpiDropRate: $('kpiDropRate'),
        kpiAllow: $('kpiAllow'),
        kpiSrcIps: $('kpiSrcIps'),
        kpiDstPorts: $('kpiDstPorts'),
        kpiAlerts: $('kpiAlerts'),
        alertsList: $('alertsList'),
        timelineChart: $('timelineChart'),
        topIps: $('topIps'),
        topPorts: $('topPorts'),
        eventsBody: $('eventsBody'),
        eventCountHint: $('eventCountHint'),
        lastUpdated: $('lastUpdated'),
        fAction: $('fAction'),
        fProtocol: $('fProtocol'),
        fPath: $('fPath'),
        fSrcIp: $('fSrcIp'),
        fDstPort: $('fDstPort'),
        fSearch: $('fSearch')
    };

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function buildQuery() {
        const p = new URLSearchParams();
        if (els.fAction.value) p.set('action', els.fAction.value);
        if (els.fProtocol.value) p.set('protocol', els.fProtocol.value);
        if (els.fPath.value) p.set('path', els.fPath.value);
        if (els.fSrcIp.value.trim()) p.set('srcIp', els.fSrcIp.value.trim());
        if (els.fDstPort.value.trim()) p.set('dstPort', els.fDstPort.value.trim());
        if (els.fSearch.value.trim()) p.set('search', els.fSearch.value.trim());
        if (simulateMode) p.set('simulate', 'true');
        p.set('limit', '200');
        return p.toString();
    }

    function renderStatus(data) {
        const badge = els.sourceBadge;
        const banner = els.statusBanner;

        if (data.sourceMode === 'REAL') {
            badge.className = 'badge badge-real';
            badge.textContent = 'REAL: pfirewall.log';
            banner.className = 'banner banner-info hidden';
        } else if (data.sourceMode === 'SIMULATED') {
            badge.className = 'badge badge-sim';
            badge.textContent = 'SIMULADO (DEMO)';
            banner.className = 'banner banner-warn';
            banner.textContent = data.statusMessage || 'Dados simulados para demonstração.';
        } else {
            badge.className = 'badge badge-err';
            badge.textContent = data.sourceMode === 'MISSING' ? 'LOG NÃO ENCONTRADO' : 'ERRO DE LEITURA';
            banner.className = 'banner banner-err';
            banner.innerHTML = `${escapeHtml(data.statusMessage)} — Clique em <strong>Demo: OFF</strong> no topo se quiser visualizar o dashboard com dados simulados.`;
        }
    }

    function renderAlerts(alerts) {
        if (!alerts || alerts.length === 0) {
            els.alertsList.innerHTML = '<div class="empty">Nenhum alerta detectado na janela atual.</div>';
            return;
        }
        els.alertsList.innerHTML = alerts.map((a) => `
            <div class="alert-card ${a.severity === 'HIGH' ? 'sev-high' : ''}">
                <div>
                    <div class="alert-title">[${escapeHtml(a.severity)}] ${escapeHtml(a.title)}</div>
                    <div class="alert-meta">${escapeHtml(a.details)} &middot; Último evento: ${escapeHtml(formatTime(a.lastSeen))}</div>
                </div>
                <div style="display:flex;gap:8px;align-items:center;">
                    <span class="badge badge-mitre">${escapeHtml(a.mitreTechnique)}</span>
                    <button class="btn btn-ghost" type="button" data-filter-ip="${escapeHtml(a.sourceIp)}">Filtrar IP</button>
                </div>
            </div>
        `).join('');

        els.alertsList.querySelectorAll('[data-filter-ip]').forEach((btn) => {
            btn.addEventListener('click', () => {
                els.fSrcIp.value = btn.getAttribute('data-filter-ip');
                els.fAction.value = 'DROP';
                loadSnapshot();
            });
        });
    }

    function renderTimeline(buckets) {
        if (!buckets || buckets.length === 0) {
            els.timelineChart.innerHTML = '<div class="empty" style="width:100%;">Sem dados para a linha do tempo.</div>';
            return;
        }
        const width = 620;
        const height = 190;
        const padBottom = 26;
        const padTop = 10;
        const chartH = height - padBottom - padTop;
        const maxVal = Math.max(1, ...buckets.map((b) => b.drops + b.allows));
        const slot = width / buckets.length;
        const barW = Math.max(6, Math.min(24, slot - 4));

        const bars = buckets.map((b, i) => {
            const x = i * slot + (slot - barW) / 2;
            const totalH = ((b.drops + b.allows) / maxVal) * chartH;
            const dropH = (b.drops / maxVal) * chartH;
            const allowH = totalH - dropH;

            const yAllow = padTop + (chartH - totalH);
            const yDrop = yAllow + allowH;

            const showLabel = buckets.length <= 12 || i % Math.ceil(buckets.length / 8) === 0;
            const labelSvg = showLabel
                ? `<text x="${x + barW / 2}" y="${height - 8}" text-anchor="middle" fill="#8ea0c0" font-size="10">${escapeHtml(b.label)}</text>`
                : '';

            return `
                <g>
                    <title>${escapeHtml(b.label)} — DROP: ${b.drops}, ALLOW: ${b.allows}</title>
                    <rect x="${x}" y="${yAllow}" width="${barW}" height="${Math.max(0, allowH)}" fill="#22c55e" rx="2" />
                    <rect x="${x}" y="${yDrop}" width="${barW}" height="${Math.max(0, dropH)}" fill="#ef4444" rx="2" />
                    ${labelSvg}
                </g>`;
        }).join('');

        els.timelineChart.innerHTML = `<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none">${bars}</svg>`;
    }

    function renderTopIps(items) {
        if (!items || items.length === 0) {
            els.topIps.innerHTML = '<div class="empty">Sem dados.</div>';
            return;
        }
        const maxTotal = Math.max(1, ...items.map((x) => x.total));
        els.topIps.innerHTML = items.map((x) => {
            const dropPct = (x.drops / maxTotal) * 100;
            const allowPct = (x.allows / maxTotal) * 100;
            return `
                <div class="rank-item" data-ip="${escapeHtml(x.ip)}">
                    <div class="rank-top">
                        <span>${escapeHtml(x.ip)}</span>
                        <span class="rank-counts">DROP ${x.drops} &middot; ALLOW ${x.allows} &middot; ${x.distinctPorts} portas</span>
                    </div>
                    <div class="rank-bar">
                        <div class="rank-bar-drop" style="width:${dropPct}%"></div>
                        <div class="rank-bar-allow" style="width:${allowPct}%"></div>
                    </div>
                </div>`;
        }).join('');

        els.topIps.querySelectorAll('.rank-item').forEach((row) => {
            row.addEventListener('click', () => {
                els.fSrcIp.value = row.getAttribute('data-ip');
                loadSnapshot();
            });
        });
    }

    function renderTopPorts(items) {
        if (!items || items.length === 0) {
            els.topPorts.innerHTML = '<div class="empty">Sem dados.</div>';
            return;
        }
        const maxTotal = Math.max(1, ...items.map((x) => x.total));
        els.topPorts.innerHTML = items.map((x) => {
            const dropPct = (x.drops / maxTotal) * 100;
            const allowPct = (x.allows / maxTotal) * 100;
            return `
                <div class="rank-item" data-port="${escapeHtml(x.port)}">
                    <div class="rank-top">
                        <span>${escapeHtml(x.label)}</span>
                        <span class="rank-counts">DROP ${x.drops} &middot; ALLOW ${x.allows}</span>
                    </div>
                    <div class="rank-bar">
                        <div class="rank-bar-drop" style="width:${dropPct}%"></div>
                        <div class="rank-bar-allow" style="width:${allowPct}%"></div>
                    </div>
                </div>`;
        }).join('');

        els.topPorts.querySelectorAll('.rank-item').forEach((row) => {
            row.addEventListener('click', () => {
                els.fDstPort.value = row.getAttribute('data-port');
                loadSnapshot();
            });
        });
    }

    function formatTime(iso) {
        if (!iso) return '-';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return iso;
        return d.toLocaleString('pt-BR');
    }

    function renderEvents(events) {
        els.eventCountHint.textContent = `${events.length} exibidos`;
        if (!events || events.length === 0) {
            els.eventsBody.innerHTML = '<tr><td colspan="8" class="empty">Nenhum evento corresponde aos filtros atuais.</td></tr>';
            return;
        }
        els.eventsBody.innerHTML = events.map((e) => {
            const pill = e.action === 'DROP'
                ? '<span class="pill-drop">DROP</span>'
                : '<span class="pill-allow">ALLOW</span>';
            return `
                <tr>
                    <td>${escapeHtml(formatTime(e.timestamp))}</td>
                    <td>${pill}</td>
                    <td>${escapeHtml(e.protocol)}</td>
                    <td>${escapeHtml(e.sourceIp)}:${escapeHtml(e.sourcePort)}</td>
                    <td>${escapeHtml(e.destinationIp)}:${escapeHtml(e.destinationPort)}</td>
                    <td>${escapeHtml(e.tcpFlags)}</td>
                    <td>${escapeHtml(e.size)}</td>
                    <td>${escapeHtml(e.path)}</td>
                </tr>`;
        }).join('');
    }

    async function loadSnapshot() {
        try {
            const res = await fetch(`/api/firewall/snapshot?${buildQuery()}`, { cache: 'no-store' });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const data = await res.json();

            renderStatus(data);
            els.kpiTotal.textContent = data.totalEvents;
            els.kpiDrop.textContent = data.dropCount;
            els.kpiDropRate.textContent = `${data.dropRatePercent}% do tráfego`;
            els.kpiAllow.textContent = data.allowCount;
            els.kpiSrcIps.textContent = data.uniqueSourceIps;
            els.kpiDstPorts.textContent = `${data.uniqueDestinationPorts} portas destino`;
            els.kpiAlerts.textContent = data.alerts.length;

            renderAlerts(data.alerts);
            renderTimeline(data.timeline);
            renderTopIps(data.topSourceIps);
            renderTopPorts(data.topDestinationPorts);
            renderEvents(data.recentEvents);

            els.lastUpdated.textContent = `Atualizado: ${formatTime(data.generatedAt)}`;
        } catch (err) {
            els.sourceBadge.className = 'badge badge-err';
            els.sourceBadge.textContent = 'ERRO DE CONEXÃO';
            els.statusBanner.className = 'banner banner-err';
            els.statusBanner.textContent = `Falha ao consultar /api/firewall/snapshot: ${err.message}`;
        }
    }

    function setupTimer() {
        if (timerId) clearInterval(timerId);
        const ms = Number(els.refreshInterval.value);
        if (ms > 0) timerId = setInterval(loadSnapshot, ms);
    }

    els.btnRefresh.addEventListener('click', loadSnapshot);
    els.refreshInterval.addEventListener('change', setupTimer);

    els.btnToggleSim.addEventListener('click', () => {
        simulateMode = !simulateMode;
        els.btnToggleSim.textContent = simulateMode ? 'Demo: ON' : 'Demo: OFF';
        els.btnToggleSim.className = simulateMode ? 'btn btn-warn' : 'btn btn-ghost';
        loadSnapshot();
    });

    els.btnExport.addEventListener('click', () => {
        window.location.href = `/api/firewall/export?${buildQuery()}`;
    });

    els.btnClearFilters.addEventListener('click', () => {
        els.fAction.value = '';
        els.fProtocol.value = '';
        els.fPath.value = '';
        els.fSrcIp.value = '';
        els.fDstPort.value = '';
        els.fSearch.value = '';
        loadSnapshot();
    });

    [els.fAction, els.fProtocol, els.fPath].forEach((el) => el.addEventListener('change', loadSnapshot));
    let debounce;
    [els.fSrcIp, els.fDstPort, els.fSearch].forEach((el) => {
        el.addEventListener('input', () => {
            clearTimeout(debounce);
            debounce = setTimeout(loadSnapshot, 250);
        });
    });

    setupTimer();
    loadSnapshot();
})();
