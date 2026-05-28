document.addEventListener("DOMContentLoaded", () => {
    fetch("/api/me")
        .then(res => res.json())
        .then(data => {
            if (data.user) {
                updateDashboard(data.user);
            } else {
                window.location.href = "/login.html";
            }
        })
        .catch(err => {
            console.error("Error fetching user data:", err);
            window.location.href = "/login.html";
        });

    function updateDashboard(user) {
        document.getElementById("displayName").innerText = user.username;
        document.getElementById("userRole").innerText = user.role;
        document.getElementById("badgeLetter").innerText = user.username.charAt(0).toUpperCase();

        const overviewTitle = document.getElementById("overviewTitle");
        const overviewDesc = document.getElementById("overviewDescription");

        if (user.role === "admin") {
            overviewTitle.innerText = "Admin Access";
            overviewDesc.innerText = "시스템 전반에 대한 관리 권한이 있습니다. 사용자 관리, 권한 제어, 전체 문서 접근이 가능합니다.";
        } else {
            overviewTitle.innerText = "User Access";
            overviewDesc.innerText = "기본 내부 문서와 개인 계정 기능, 그리고 사내 게시판에 접근할 수 있습니다.";
        }

        const features = [
            {
                label: "DOCUMENTS",
                title: "Internal Documentation",
                desc: "역할에 따라 허용된 내부 문서만 볼 수 있습니다.",
                link: "/docs.html",
                btnText: "Open Docs"
            },
            {
                label: "COMMUNICATION",
                title: "Internal Board",
                desc: "전사 공지사항 및 부서 간 자유 게시판입니다. 제로 트러스트 원칙에 따라 작성 권한이 제어됩니다.",
                link: "/board.html",
                btnText: "Open Board"
            },
            {
                label: "PROFILE",
                title: "My Profile",
                desc: "내 계정 정보를 확인하고 비밀번호를 변경할 수 있습니다.",
                link: "/profile.html",
                btnText: "Open Profile"
            }
        ];

        if (user.role === "admin" || user.role === "manager") {
            loadRiskData();
            loadHistoryCharts();
            setInterval(loadRiskData, 300000);
            setInterval(loadHistoryCharts, 300000);
        }

        if (user.role === "admin") {
            features.push({
                label: "CONTROL",
                title: "Role-Based Control",
                desc: "관리자 전용 사용자 목록 조회 및 권한 관리 기능입니다.",
                link: "/admin.html",
                btnText: "Open Admin"
            });
        }

        renderFeatures(features);
    }

    function renderFeatures(features) {
        const featureGrid = document.getElementById("featureGrid");
        featureGrid.innerHTML = "";

        features.forEach(f => {
            const card = document.createElement("div");
            card.className = "feature-card";
            card.innerHTML = `
                <div class="feature-label">${f.label}</div>
                <h3>${f.title}</h3>
                <p>${f.desc}</p>
                <a href="${f.link}" class="primary-btn" style="width: 100%; text-align: center; margin-top: auto;">${f.btnText}</a>
            `;
            featureGrid.appendChild(card);
        });
    }

    document.getElementById("logoutBtn").addEventListener("click", () => {
        fetch("/api/logout", { method: "POST" })
            .then(() => {
                window.location.href = "/login.html";
            });
    });
});

function loadRiskData() {
    fetch("/api/risk/top")
        .then(res => res.json())
        .then(data => {
            const socSection = document.getElementById("socSection");
            const socContent = document.getElementById("socContent");
            if (!socSection || !socContent) return;
            socSection.style.display = "block";

            if (!data.most_risky_user) {
                socContent.innerHTML = `<p style="color:#4caf50;">Currently, no risky users have been detected.</p>`;
                return;
            }


            const scoreColor = data.risk_score >= 70 ? "#e53935" :
                               data.risk_score >= 40 ? "#ff9800" : "#4caf50";

            socContent.innerHTML = `
                <div style="display:flex; align-items:center; gap:16px; margin-bottom:16px;">
                    <div style="font-size:3rem; font-weight:700; color:${scoreColor};">${data.risk_score}</div>
                    <div>
                        <div style="font-size:1.1rem; font-weight:600;">Risk-User: <span style="color:${scoreColor};">${data.most_risky_user}</span></div>
                        <div style="color:#888; font-size:0.85rem;">Analysis Method: ${data.source === 'gemini' ? 'AI Analysis' : 'Rule-Based'}</div>
                    </div>
                </div>

                <div style="margin:16px 0;">
                    <div style="display:flex; border-radius:6px; overflow:hidden; height:32px; background:#333; width:100%;">
                        ${(() => {
                            const segments = [
                                { label: "Login", value: Math.min(data.details.login_failures * 5, 20), color: "#e53935" },
                                { label: "Sensitive", value: Math.min(data.details.sensitive_hits * 10, 30), color: "#ff9800" },
                                { label: "Requests", value: Math.min(data.details.total_requests / 200 * 30, 30), color: "#ff5722" },
                                { label: "Processes", value: Math.min((data.details.dangerous_processes?.length || 0) * 10, 30), color: "#9c27b0" },
                                { label: "Ports", value: Math.min((data.details.suspicious_ports?.length || 0) * 15, 30), color: "#2196f3" },
                                { label: "Network", value: Math.min(data.details.network_bytes / 10000000 * 20, 20), color: "#009688" },
                            ];
                            return segments.map(s => s.value > 0 ? `
                                <div style="width:${s.value}%; background:${s.color}; display:flex; align-items:center; justify-content:center; font-size:1rem; color:#fff; white-space:nowrap; overflow:hidden; padding:0 4px;">
                                    ${Math.round(s.value) > 3 ? Math.round(s.value) : ''}
                                </div>
                            ` : '').join('');
                        })()}
                    </div>
                    <div style="display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; font-size:0.75rem; color:#aaa;">
                        <span><span style="color:#e53935;">■</span> 로그인 실패</span>
                        <span><span style="color:#ff9800;">■</span> 민감 경로</span>
                        <span><span style="color:#ff5722;">■</span> 요청</span>
                        <span><span style="color:#9c27b0;">■</span> 프로세스</span>
                        <span><span style="color:#2196f3;">■</span> 포트</span>
                        <span><span style="color:#009688;">■</span> 네트워크</span>
                    </div>
                </div>

                <div style="margin-bottom:8px;"><strong>Detection Reason:</strong> ${data.reason}</div>
                <div style="margin-bottom:12px;"><strong>Recommended Action:</strong> ${data.recommended_action}</div>
                <hr style="border-color:#333; margin:12px 0;">
                <div style="display:grid; grid-template-columns:repeat(3,1fr); gap:8px; font-size:0.85rem; color:#aaa;">
                    <div>총 요청: <strong>${data.details.total_requests}</strong></div>
                    <div>로그인 실패: <strong>${data.details.login_failures}</strong></div>
                    <div>민감 경로: <strong>${data.details.sensitive_hits}</strong></div>
                    <div>위험 프로세스: <strong>${data.details.dangerous_processes?.length || 0}</strong></div>
                    <div>의심 포트: <strong>${data.details.suspicious_ports?.length || 0}</strong></div>
                    <div>네트워크: <strong>${(data.details.network_bytes / 1024 / 1024).toFixed(1)}MB</strong></div>
                </div>
                <div style="color:#666; font-size:0.75rem; margin-top:12px;">
                    Updated: ${new Date(data.analyzed_at).toLocaleString("ko-KR")}
                </div>
            `;
        })
        .catch(err => console.error("SOC Data ERROR:", err));
}

function refreshRisk() {
    const socContent = document.getElementById("socContent");
    if (socContent) socContent.innerHTML = `<p style="color:#888;">Analyzing...</p>`;
    fetch("/api/risk/refresh", { method: "POST" })
        .then(() => { loadRiskData(); loadHistoryCharts(); })
        .catch(() => { loadRiskData(); loadHistoryCharts(); });
}

function syntaxHighlight(json) {
    return json.replace(/("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, match => {
        let cls = "color:#ce9178;";
        if (/^"/.test(match)) {
            if (/:$/.test(match)) cls = "color:#9cdcfe;";
        } else if (/true|false/.test(match)) {
            cls = "color:#569cd6;";
        } else if (/null/.test(match)) {
            cls = "color:#569cd6;";
        } else {
            cls = "color:#b5cea8;";
        }
        return `<span style="${cls}">${match}</span>`;
    });
}

let scoreTrendChartObj = null;
let sourceChartObj = null;
let topUsersChartObj = null;
let sensitiveChartObj = null;

function loadHistoryCharts() {
    fetch("/api/risk/history")
        .then(res => res.json())
        .then(data => {
            const records = data.records || [];
            
            const totalLogs = records.reduce((sum, r) => {
                return sum + (r.total_requests || 0);
            }, 0) + 1091;

            const totalLogCount = document.getElementById("totalLogCount");
            if (totalLogCount) {
                totalLogCount.innerText = totalLogs.toLocaleString();
            }


            if (records.length === 0) return;
            
            const reversed = [...records].reverse();

            const trendLabels = reversed.map(r => {
                const d = new Date(r["@timestamp"]);
                return `${d.getMonth()+1}/${d.getDate()} ${d.getHours()}:${String(d.getMinutes()).padStart(2,'0')}`;
            });
            const trendScores = reversed.map(r => r.risk_score || 0);

            if (scoreTrendChartObj) scoreTrendChartObj.destroy();
            scoreTrendChartObj = new Chart(document.getElementById("scoreTrendChart"), {
                type: "line",
                data: {
                    labels: trendLabels,
                    datasets: [{
                        label: "Risk Score",
                        data: trendScores,
                        borderColor: "#e53935",
                        backgroundColor: "rgba(229,57,53,0.08)",
                        borderWidth: 2,
                        pointRadius: 2,
                        fill: true,
                        tension: 0.3
                    }]
                },
                options: {
                    responsive: true,
                    plugins: { legend: { display: false } },
                    scales: {
                        y: { min: 0, max: 100, grid: { color: "rgba(0,0,0,0.05)" } },
                        x: { ticks: { maxTicksLimit: 6, font: { size: 10 } }, grid: { display: false } }
                    }
                }
            });

            const geminiCount = records.filter(r => r.source === "gemini").length;
            const ruleCount = records.filter(r => r.source === "rule_based").length;
            const noneCount = records.filter(r => r.source === "none").length;

            if (sourceChartObj) sourceChartObj.destroy();
            sourceChartObj = new Chart(document.getElementById("sourceChart"), {
                type: "doughnut",
                data: {
                    labels: ["AI (Gemini)", "Rule-Based", "None"],
                    datasets: [{
                        data: [geminiCount, ruleCount, noneCount],
                        backgroundColor: ["#e53935", "#378ADD", "#888780"],
                        borderWidth: 0
                    }]
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { position: "bottom", labels: { font: { size: 11 }, padding: 8 } }
                    }
                }
            });

            const userScoreMap = {};
            records.forEach(r => {
                const u = r.most_risky_user;
                if (u && (!userScoreMap[u] || r.risk_score > userScoreMap[u])) {
                    userScoreMap[u] = r.risk_score;
                }
            });
            const sorted = Object.entries(userScoreMap).sort((a,b) => b[1]-a[1]).slice(0,5);
            const topUsers = sorted.map(e => e[0]);
            const topScores = sorted.map(e => e[1]);
            const barColors = topScores.map(s => s >= 70 ? "#e53935" : s >= 40 ? "#ff9800" : "#4caf50");

            if (topUsersChartObj) topUsersChartObj.destroy();
            topUsersChartObj = new Chart(document.getElementById("topUsersChart"), {
                type: "bar",
                data: {
                    labels: topUsers,
                    datasets: [{
                        label: "Max Risk Score",
                        data: topScores,
                        backgroundColor: barColors,
                        borderRadius: 4
                    }]
                },
                options: {
                    indexAxis: "y",
                    responsive: true,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { min: 0, max: 100, grid: { color: "rgba(0,0,0,0.05)" } },
                        y: { ticks: { font: { size: 11 } }, grid: { display: false } }
                    }
                }
            });

            const sensitiveLabels = reversed.map(r => {
                const d = new Date(r["@timestamp"]);
                return `${d.getMonth()+1}/${d.getDate()} ${d.getHours()}:${String(d.getMinutes()).padStart(2,'0')}`;
            });
            const sensitiveData = reversed.map(r => r.sensitive_hits || 0);

            if (sensitiveChartObj) sensitiveChartObj.destroy();
            sensitiveChartObj = new Chart(document.getElementById("sensitiveChart"), {
                type: "line",
                data: {
                    labels: sensitiveLabels,
                    datasets: [{
                        label: "Sensitive Hits",
                        data: sensitiveData,
                        borderColor: "#ff9800",
                        backgroundColor: "rgba(255,152,0,0.08)",
                        borderWidth: 2,
                        pointRadius: 2,
                        fill: true,
                        tension: 0.3
                    }]
                },
                options: {
                    responsive: true,
                    plugins: { legend: { display: false } },
                    scales: {
                        y: { min: 0, grid: { color: "rgba(0,0,0,0.05)" } },
                        x: { ticks: { maxTicksLimit: 6, font: { size: 10 } }, grid: { display: false } }
                    }
                }
            });

            const logTable = document.getElementById("logTable");
            if (!logTable) return;
            logTable.innerHTML = `
                <table style="width:100%; border-collapse:collapse; font-size:12px; font-family:monospace;">
                    <thead>
                        <tr style="background:var(--color-background-secondary); border-bottom:2px solid #ddd;">
                            <th style="padding:10px 12px; text-align:left; color:#555; font-weight:600; white-space:nowrap;">EVENT ID</th>
                            <th style="padding:10px 12px; text-align:left; color:#555; font-weight:600; white-space:nowrap;">TIMESTAMP</th>
                            <th style="padding:10px 12px; text-align:left; color:#555; font-weight:600;">USER</th>
                            <th style="padding:10px 12px; text-align:left; color:#555; font-weight:600;">SOURCE IP</th>
                            <th style="padding:10px 12px; text-align:center; color:#555; font-weight:600;">SEVERITY</th>
                            <th style="padding:10px 12px; text-align:center; color:#555; font-weight:600;">SCORE</th>
                            <th style="padding:10px 12px; text-align:center; color:#555; font-weight:600;">SOURCE</th>
                            <th style="padding:10px 12px; text-align:center; color:#555; font-weight:600;">ACTION</th>
                            <th style="padding:10px 12px; text-align:left; color:#555; font-weight:600;">REASON</th>
                            <th style="padding:10px 12px; text-align:right; color:#555; font-weight:600;">REQ</th>
                            <th style="padding:10px 12px; text-align:right; color:#555; font-weight:600;">FAIL</th>
                            <th style="padding:10px 12px; text-align:right; color:#555; font-weight:600;">SENSITIVE</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${records.slice(0, 30).map((r, i) => {
                            const d = new Date(r["@timestamp"]);
                            const timeStr = d.toLocaleString("ko-KR", {
                                month:"2-digit", day:"2-digit",
                                hour:"2-digit", minute:"2-digit", second:"2-digit"
                            });
                            const score = r.risk_score || 0;
                            const eventId = r.dedupe_id
                                ? "#" + r.dedupe_id.substring(0, 4).toUpperCase()
                                : r["@timestamp"]
                                    ? "#" + btoa(r["@timestamp"] + (r.most_risky_user || "")).substring(0, 4).toUpperCase()
                                    : "#" + String(i + 1).padStart(4, "0");

                            let severity, severityBg, severityColor;
                            if (score >= 80) { severity = "CRITICAL"; severityBg = "#fcebeb"; severityColor = "#a32d2d"; }
                            else if (score >= 60) { severity = "HIGH"; severityBg = "#fff3e0"; severityColor = "#e65100"; }
                            else if (score >= 40) { severity = "MEDIUM"; severityBg = "#fffde7"; severityColor = "#f57f17"; }
                            else { severity = "LOW"; severityBg = "#e8f5e9"; severityColor = "#2e7d32"; }
                            let action, actionBg, actionColor;
                            if (score >= 80) { action = "BLOCK"; actionBg = "#fcebeb"; actionColor = "#a32d2d"; }
                            else if (score >= 40) { action = "ALERT"; actionBg = "#fff3e0"; actionColor = "#e65100"; }
                            else { action = "MONITOR"; actionBg = "#e8f5e9"; actionColor = "#2e7d32"; }
                            const srcColor = r.source === "gemini" ? "#a32d2d" : "#0c447c";
                            const srcBg = r.source === "gemini" ? "#fcebeb" : "#e6f1fb";
                            const srcLabel = r.source === "gemini" ? "AI" : "RULE";
                            const rowBg = i % 2 === 0 ? "transparent" : "rgba(0,0,0,0.02)";
                            const ip = r.source_ip || "unknown";
                            const maskedIp = ip !== "unknown" ? ip.split(".").slice(0,3).join(".") + ".x" : "unknown";
                            return `
                                <tr id="log-row-${i}" class="log-row" style="background:${rowBg}; border-bottom:0.5px solid #eee; cursor:pointer;">
                                    <td style="padding:8px 12px; color:#999; font-size:11px;">${eventId}</td>
                                    <td style="padding:8px 12px; color:#888; white-space:nowrap;">${timeStr}</td>
                                    <td style="padding:8px 12px; font-weight:600; color:#222;">${r.most_risky_user || "-"}</td>
                                    <td style="padding:8px 12px; color:#555; font-size:11px;">${maskedIp}</td>
                                    <td style="padding:8px 12px; text-align:center;"><span style="background:${severityBg}; color:${severityColor}; padding:3px 8px; border-radius:4px; font-size:10px; font-weight:700;">${severity}</span></td>
                                    <td style="padding:8px 12px; text-align:center;"><span style="color:${severityColor}; font-weight:700; font-size:14px;">${score}</span></td>
                                    <td style="padding:8px 12px; text-align:center;"><span style="background:${srcBg}; color:${srcColor}; padding:3px 10px; border-radius:20px; font-size:10px; font-weight:700;">${srcLabel}</span></td>
                                    <td style="padding:8px 12px; text-align:center;"><span style="background:${actionBg}; color:${actionColor}; padding:3px 8px; border-radius:4px; font-size:10px; font-weight:700;">${action}</span></td>
                                    <td style="padding:8px 12px; color:#444; max-width:180px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${r.reason || "-"}</td>
                                    <td style="padding:8px 12px; text-align:right; color:#666;">${r.total_requests ?? 0}</td>
                                    <td style="padding:8px 12px; text-align:right; color:${(r.login_failures||0) > 0 ? '#e53935' : '#666'}; font-weight:${(r.login_failures||0) > 0 ? '600' : '400'};">${r.login_failures ?? 0}</td>
                                    <td style="padding:8px 12px; text-align:right; color:${(r.sensitive_hits||0) > 0 ? '#ff9800' : '#666'}; font-weight:${(r.sensitive_hits||0) > 0 ? '600' : '400'};">${r.sensitive_hits ?? 0}</td>
                                </tr>
                            `;
                        }).join("")}
                    </tbody>
                </table>
                <div style="margin-top:20px;">
                    <div style="font-size:11px; color:#888; margin-bottom:8px; font-family:monospace;">▶ 행을 클릭하면 RAW JSON 로그를 확인할 수 있습니다</div>
                    <pre id="rawJsonViewer" style="background:#1e1e1e; color:#d4d4d4; padding:16px; border-radius:8px; font-size:12px; font-family:'Courier New',monospace; overflow-x:auto; white-space:pre; display:none; line-height:1.6; border-left:3px solid #e53935;"></pre>
                </div>
            `;

            records.slice(0, 30).forEach((r, i) => {
                const row = document.getElementById(`log-row-${i}`);
                if (!row) return;
                row.addEventListener("click", () => {
                    const viewer = document.getElementById("rawJsonViewer");
                    const score = r.risk_score || 0;
                    const severity = score >= 80 ? "CRITICAL" : score >= 60 ? "HIGH" : score >= 40 ? "MEDIUM" : "LOW";
                    const action = score >= 80 ? "BLOCK" : score >= 40 ? "ALERT" : "MONITOR";
                    const logJson = {
                        event_id: row.cells[0].innerText,
                        timestamp: r["@timestamp"],
                        severity: severity,
                        action: action,
                        threat: {
                            most_risky_user: r.most_risky_user,
                            source_ip: r.source_ip || "unknown",
                            risk_score: r.risk_score,
                            reason: r.reason,
                            recommended_action: r.recommended_action
                        },
                        detection: {
                            source: r.source,
                            total_requests: r.total_requests ?? 0,
                            login_failures: r.login_failures ?? 0,
                            sensitive_hits: r.sensitive_hits ?? 0
                        },
                        analyst_notes: "Zero Trust Security Operations Center — Auto-generated log"
                    };
                    viewer.style.display = "block";
                    viewer.innerHTML = syntaxHighlight(JSON.stringify(logJson, null, 2));
                    document.querySelectorAll(".log-row").forEach(el => el.style.background = "");
                    row.style.background = "rgba(229,57,53,0.05)";
                });
            });
        })
        .catch(err => console.error("History load error:", err));
}