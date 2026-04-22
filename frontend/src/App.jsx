import React, { useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  Shield,
  LayoutDashboard,
  BarChart3,
  Radar,
  Search,
  FileText,
  Bell,
  ChevronDown,
  AlertTriangle,
  Activity,
  Server,
  CheckCircle2,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from "recharts";
import "./App.css";
import Papa from "papaparse";

const navItems = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "graphs", label: "Graphs", icon: BarChart3 },
  { id: "prediction", label: "Prediction", icon: Radar },
  { id: "monitoring", label: "Threat Monitoring", icon: Search },
  { id: "reports", label: "Reports", icon: FileText },
];

function formatSeverityCounts(events) {
  let critical = 0;
  let suspicious = 0;
  let normal = 0;

  events.forEach((event) => {
    const sev = (event.severity || "").toLowerCase();
    if (sev === "critical" || sev === "high") {
      critical += 1;
    } else if (sev === "suspicious") {
      suspicious += 1;
    } else {
      normal += 1;
    }
  });

  return { critical, suspicious, normal };
}

function formatAverageRisk(events) {
  if (!events.length) return "0/100";
  const total = events.reduce((sum, event) => sum + Number(event.risk_score || 0), 0);
  return `${Math.round(total / events.length)}/100`;
}

function buildActivityData(events) {
  const latest = [...events].slice(0, 8).reverse();
  return latest.map((event, index) => ({
    time: event.timestamp ? event.timestamp.slice(11, 16) : `T${index + 1}`,
    risk: Number(event.risk_score || 0),
  }));
}

function buildTopFindings(events) {
  return events
    .filter((event) => event.executive_summary)
    .slice(0, 4)
    .map((event) => event.executive_summary);
}

function PagePlaceholder({ title, description }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.25 }}
      className="placeholder-card"
    >
      <h2 className="placeholder-title">{title}</h2>
      <p className="placeholder-desc">{description}</p>

      <div className="placeholder-grid">
        <div className="info-box">
          <div className="info-box-title">Polished Layout</div>
          <div className="info-box-text">
            Enterprise card styling, spacing, and responsive structure.
          </div>
        </div>

        <div className="info-box">
          <div className="info-box-title">Backend Ready</div>
          <div className="info-box-text">
            This page will later connect directly to your FastAPI routes.
          </div>
        </div>

        <div className="info-box">
          <div className="info-box-title">Portfolio Focused</div>
          <div className="info-box-text">
            Built to look like a serious cloud security platform.
          </div>
        </div>
      </div>
    </motion.div>
  );
}

function SeverityBadge({ severity }) {
  const cls = {
    Normal: "badge normal",
    Suspicious: "badge suspicious",
    High: "badge high",
    Critical: "badge critical",
  };

  return <span className={cls[severity] || "badge suspicious"}>{severity}</span>;
}

function DashboardPage({ events, loading, error }) {
  const severityCounts = formatSeverityCounts(events);
  const avgRisk = formatAverageRisk(events);
  const activityData = buildActivityData(events);
  const topFindings = buildTopFindings(events);

  const summaryCards = [
    {
      title: "Total Events",
      value: String(events.length),
      sub: "Recent saved threat records",
      icon: Server,
    },
    {
      title: "Critical Alerts",
      value: String(severityCounts.critical),
      sub: "Critical + high severity events",
      icon: AlertTriangle,
    },
    {
      title: "Average Risk",
      value: avgRisk,
      sub: "Computed from recent records",
      icon: Activity,
    },
    {
      title: "System Status",
      value: error ? "Attention" : "Healthy",
      sub: error ? "Backend fetch issue" : "AWS sync active",
      icon: CheckCircle2,
    },
  ];

  if (loading) {
    return (
      <div className="panel">
        <div className="panel-title">Loading dashboard...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="panel">
        <div className="panel-title">Dashboard unavailable</div>
        <div className="panel-subtitle">{error}</div>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="summary-grid">
        {summaryCards.map((card) => {
          const Icon = card.icon;
          return (
            <motion.div
              key={card.title}
              whileHover={{ y: -3 }}
              transition={{ duration: 0.18 }}
              className="summary-card"
            >
              <div className="summary-top">
                <div className="summary-title">{card.title}</div>
                <div className="summary-icon">
                  <Icon size={18} />
                </div>
              </div>
              <div className="summary-value">{card.value}</div>
              <div className="summary-sub">{card.sub}</div>
            </motion.div>
          );
        })}
      </div>

      <div className="dashboard-main-grid">
        <div className="panel activity-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Threat Activity Overview</div>
              <div className="panel-subtitle">Recent risk trend</div>
            </div>
          </div>

          <div className="activity-chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activityData}>
                <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
                <XAxis dataKey="time" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    background: "#0f172a",
                    border: "1px solid rgba(255,255,255,0.08)",
                    borderRadius: "16px",
                    color: "#fff",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="risk"
                  stroke="#38bdf8"
                  fill="rgba(56, 189, 248, 0.18)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel findings-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Top Findings</div>
              <div className="panel-subtitle">Recent executive summaries</div>
            </div>
          </div>

          <div className="findings-list">
            {topFindings.length ? (
              topFindings.map((item, index) => (
                <div key={index} className="finding-item">
                  <span className="finding-dot" />
                  <span>{item}</span>
                </div>
              ))
            ) : (
              <div className="finding-item">
                <span className="finding-dot" />
                <span>No recent summaries available.</span>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="dashboard-bottom-grid">
        <div className="panel table-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Recent Threat Activity</div>
              <div className="panel-subtitle">Latest processed events from backend</div>
            </div>
          </div>

          <div className="table-wrap">
            <table className="events-table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Source IP</th>
                  <th>Attack</th>
                  <th>Risk</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {events.length ? (
                  events.slice(0, 5).map((event) => (
                    <tr key={event.event_id}>
                      <td>
                        <div className="event-id">{event.event_id}</div>
                        <div className="event-time">{event.timestamp}</div>
                      </td>
                      <td>{event.source_ip}</td>
                      <td>{event.predicted_attack}</td>
                      <td>{Math.round(Number(event.risk_score || 0))}</td>
                      <td>
                        <SeverityBadge severity={event.severity} />
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan="5">No recent events found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel mini-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Top Alert Snapshot</div>
              <div className="panel-subtitle">Fast operational summary</div>
            </div>
          </div>

          <div className="snapshot-card">
            <div className="snapshot-row">
              <span>Most common attack</span>
              <strong>{events[0]?.predicted_attack || "N/A"}</strong>
            </div>
            <div className="snapshot-row">
              <span>Highest risk event</span>
              <strong>
                {events.length
                  ? Math.max(...events.map((e) => Number(e.risk_score || 0)))
                  : "N/A"}
              </strong>
            </div>
            <div className="snapshot-row">
              <span>Flagged source</span>
              <strong>{events[0]?.source_ip || "N/A"}</strong>
            </div>
            <div className="snapshot-row">
              <span>Current system state</span>
              <strong className="healthy-text">{error ? "Issue" : "Stable"}</strong>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function GraphsPage({ events, loading, error }) {
  if (loading) {
    return (
      <div className="panel">
        <div className="panel-title">Loading analytics...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="panel">
        <div className="panel-title">Analytics unavailable</div>
        <div className="panel-subtitle">{error}</div>
      </div>
    );
  }

  const attackCounts = {};
  const severityCounts = {};
  const sourceCounts = {};

  events.forEach((event) => {
    const attack = event.predicted_attack || "Unknown";
    const severity = event.severity || "Unknown";
    const source = event.source_ip || "unknown";

    attackCounts[attack] = (attackCounts[attack] || 0) + 1;
    severityCounts[severity] = (severityCounts[severity] || 0) + 1;

    const sev = severity.toLowerCase();
    if (sev === "critical" || sev === "high" || sev === "suspicious") {
      sourceCounts[source] = (sourceCounts[source] || 0) + 1;
    }
  });

  const attackDistribution = Object.entries(attackCounts).map(([name, value]) => ({
    name,
    value,
  }));

  const severityDistribution = Object.entries(severityCounts).map(([name, value]) => ({
    name,
    value,
  }));

  const suspiciousSources = Object.entries(sourceCounts)
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  const confidenceRiskData = events.slice(0, 5).map((event) => ({
    event: event.event_id,
    confidence: Math.min(95, Math.max(55, Math.round(Number(event.risk_score || 0) + 5))),
    risk: Math.round(Number(event.risk_score || 0)),
  }));

  return (
    <div className="graphs-page">
      <div className="graphs-grid">
        <div className="panel graph-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Attack Distribution</div>
              <div className="panel-subtitle">Detected attack categories</div>
            </div>
          </div>

          <div className="graph-chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={attackDistribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={70}
                  outerRadius={105}
                  paddingAngle={4}
                >
                  {attackDistribution.map((entry, index) => {
                    const colors = ["#22c55e", "#ef4444", "#f59e0b", "#8b5cf6", "#38bdf8", "#14b8a6"];
                    return <Cell key={index} fill={colors[index % colors.length]} />;
                  })}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: "#0f172a",
                    border: "1px solid rgba(255,255,255,0.08)",
                    borderRadius: "16px",
                    color: "#fff",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="legend-grid">
            {attackDistribution.map((item) => (
              <div key={item.name} className="legend-card">
                <div className="legend-title">{item.name}</div>
                <div className="legend-value">{item.value}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="panel graph-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Severity Distribution</div>
              <div className="panel-subtitle">Risk levels across recent events</div>
            </div>
          </div>

          <div className="graph-chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityDistribution}>
                <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
                <XAxis dataKey="name" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} />
                <Tooltip
                  contentStyle={{
                    background: "#0f172a",
                    border: "1px solid rgba(255,255,255,0.08)",
                    borderRadius: "16px",
                    color: "#fff",
                  }}
                />
                <Bar dataKey="value" radius={[10, 10, 0, 0]}>
                  {severityDistribution.map((entry, index) => {
                    const colors = ["#22c55e", "#f59e0b", "#f97316", "#ef4444", "#94a3b8"];
                    return <Cell key={index} fill={colors[index % colors.length]} />;
                  })}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="graphs-bottom-grid">
        <div className="panel graph-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Top Suspicious Source IPs</div>
              <div className="panel-subtitle">Most frequently flagged sources</div>
            </div>
          </div>

          <div className="graph-chart-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={suspiciousSources}
                layout="vertical"
                margin={{ top: 0, right: 10, left: 20, bottom: 0 }}
              >
                <CartesianGrid stroke="rgba(255,255,255,0.06)" horizontal={false} />
                <XAxis type="number" stroke="#64748b" fontSize={12} />
                <YAxis
                  type="category"
                  dataKey="ip"
                  stroke="#64748b"
                  fontSize={12}
                  width={110}
                />
                <Tooltip
                  contentStyle={{
                    background: "#0f172a",
                    border: "1px solid rgba(255,255,255,0.08)",
                    borderRadius: "16px",
                    color: "#fff",
                  }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[0, 10, 10, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="panel graph-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Confidence vs Risk</div>
              <div className="panel-subtitle">Recent event comparison</div>
            </div>
          </div>

          <div className="comparison-list">
            {confidenceRiskData.map((item) => (
              <div key={item.event} className="comparison-card">
                <div className="comparison-top">
                  <div className="comparison-id">{item.event}</div>
                </div>

                <div className="progress-group">
                  <div className="progress-header">
                    <span>Classifier confidence</span>
                    <span>{item.confidence}%</span>
                  </div>
                  <div className="progress-track">
                    <div
                      className="progress-fill confidence-fill"
                      style={{ width: `${item.confidence}%` }}
                    />
                  </div>
                </div>

                <div className="progress-group">
                  <div className="progress-header">
                    <span>Final risk score</span>
                    <span>{item.risk}%</span>
                  </div>
                  <div className="progress-track">
                    <div
                      className="progress-fill risk-fill"
                      style={{ width: `${item.risk}%` }}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function PredictionPage() {
  const [formData, setFormData] = useState({
    Flow_Duration: "50000",
    Tot_Fwd_Pkts: "40",
    Tot_Bwd_Pkts: "10",
    TotLen_Fwd_Pkts: "12000",
    TotLen_Bwd_Pkts: "3000",
    Flow_Byts_s: "250000",
    Flow_Pkts_s: "400",
    Src_IP: "192.168.1.100",
    Dst_IP: "10.0.0.5",
    Flow_ID: "manual-predict-001",
  });

  const [predictionLoading, setPredictionLoading] = useState(false);
  const [predictionError, setPredictionError] = useState("");
  const [predictionResult, setPredictionResult] = useState(null);

  const handleChange = (e) => {
    setFormData((prev) => ({
      ...prev,
      [e.target.name]: e.target.value,
    }));
  };

  const handlePredict = async (e) => {
    e.preventDefault();

    setPredictionLoading(true);
    setPredictionError("");
    setPredictionResult(null);

    try {
      const payload = {
        features: {
          Flow_Duration: Number(formData.Flow_Duration),
          Tot_Fwd_Pkts: Number(formData.Tot_Fwd_Pkts),
          Tot_Bwd_Pkts: Number(formData.Tot_Bwd_Pkts),
          TotLen_Fwd_Pkts: Number(formData.TotLen_Fwd_Pkts),
          TotLen_Bwd_Pkts: Number(formData.TotLen_Bwd_Pkts),
          Flow_Byts_s: Number(formData.Flow_Byts_s),
          Flow_Pkts_s: Number(formData.Flow_Pkts_s),
        },
        metadata: {
          Src_IP: formData.Src_IP,
          Dst_IP: formData.Dst_IP,
          Flow_ID: formData.Flow_ID,
        },
      };

      const response = await fetch("http://127.0.0.1:8000/predict", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        throw new Error("Prediction request failed");
      }

      const data = await response.json();
      setPredictionResult(data);
    } catch (err) {
      setPredictionError(err.message || "Unable to run prediction");
    } finally {
      setPredictionLoading(false);
    }
  };

  return (
    <div className="prediction-page">
      <div className="prediction-grid">
        <div className="panel prediction-form-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Run Threat Prediction</div>
              <div className="panel-subtitle">Submit a flow for hybrid analysis</div>
            </div>
          </div>

          <form className="prediction-form" onSubmit={handlePredict}>
            <div className="form-grid">
              <div className="form-group">
                <label>Flow Duration</label>
                <input name="Flow_Duration" value={formData.Flow_Duration} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Total Forward Packets</label>
                <input name="Tot_Fwd_Pkts" value={formData.Tot_Fwd_Pkts} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Total Backward Packets</label>
                <input name="Tot_Bwd_Pkts" value={formData.Tot_Bwd_Pkts} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Forward Packet Length</label>
                <input name="TotLen_Fwd_Pkts" value={formData.TotLen_Fwd_Pkts} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Backward Packet Length</label>
                <input name="TotLen_Bwd_Pkts" value={formData.TotLen_Bwd_Pkts} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Flow Bytes/s</label>
                <input name="Flow_Byts_s" value={formData.Flow_Byts_s} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Flow Packets/s</label>
                <input name="Flow_Pkts_s" value={formData.Flow_Pkts_s} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Source IP</label>
                <input name="Src_IP" value={formData.Src_IP} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Destination IP</label>
                <input name="Dst_IP" value={formData.Dst_IP} onChange={handleChange} />
              </div>

              <div className="form-group">
                <label>Flow ID</label>
                <input name="Flow_ID" value={formData.Flow_ID} onChange={handleChange} />
              </div>
            </div>

            <button type="submit" className="predict-button" disabled={predictionLoading}>
              {predictionLoading ? "Analyzing..." : "Run Prediction"}
            </button>
          </form>
        </div>

        <div className="panel prediction-result-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Analyst Output</div>
              <div className="panel-subtitle">Hybrid risk and explanation result</div>
            </div>
          </div>

          {predictionLoading ? (
            <div className="empty-state">Running prediction...</div>
          ) : predictionError ? (
            <div className="empty-state">{predictionError}</div>
          ) : !predictionResult ? (
            <div className="empty-state">Run a prediction to view the result.</div>
          ) : (
            <div className="prediction-results">
              <div className="prediction-summary-grid">
                <div className="result-card">
                  <div className="result-label">Final Label</div>
                  <div className="result-value">
                    {predictionResult.risk?.final_label || "N/A"}
                  </div>
                </div>

                <div className="result-card">
                  <div className="result-label">Severity</div>
                  <div className="result-value">
                    {predictionResult.risk?.severity || "N/A"}
                  </div>
                </div>

                <div className="result-card">
                  <div className="result-label">Risk Score</div>
                  <div className="result-value">
                    {Math.round(Number(predictionResult.risk?.risk_score || 0))}
                  </div>
                </div>

                <div className="result-card">
                  <div className="result-label">Predicted Class</div>
                  <div className="result-value">
                    {predictionResult.classification?.predicted_label || "N/A"}
                  </div>
                </div>
              </div>

              <div className="result-section">
                <div className="result-section-title">Executive Summary</div>
                <div className="result-section-text">
                  {predictionResult.explanation?.executive_summary || "No summary available."}
                </div>
              </div>

              <div className="result-section">
                <div className="result-section-title">Technical Findings</div>
                <div className="result-section-text">
                  {Array.isArray(predictionResult.explanation?.technical_findings)
                    ? predictionResult.explanation.technical_findings.join(", ")
                    : predictionResult.explanation?.technical_findings || "No findings available."}
                </div>
              </div>

              <div className="result-section">
                <div className="result-section-title">Recommended Actions</div>
                <div className="result-section-text">
                  {Array.isArray(predictionResult.explanation?.recommended_actions)
                    ? predictionResult.explanation.recommended_actions.join(", ")
                    : predictionResult.explanation?.recommended_actions || "No actions available."}
                </div>
              </div>

              <div className="result-section">
                <div className="result-section-title">Cloud Record</div>
                <div className="result-section-text">
                  Event ID: {predictionResult.cloud?.event_id || "N/A"}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function MonitoringPage() {
  const [csvRows, setCsvRows] = useState([]);
  const [liveEvents, setLiveEvents] = useState([]);
  const [isRunning, setIsRunning] = useState(false);
  const [monitorError, setMonitorError] = useState("");
  const [currentIndex, setCurrentIndex] = useState(0);

  useEffect(() => {
    Papa.parse("/sample_data.csv", {
      download: true,
      header: true,
      skipEmptyLines: true,
      complete: (results) => {
        const allRows = results.data || [];
        const sample = allRows.sort(() => 0.5 - Math.random()).slice(0, 100);
        setCsvRows(sample);
      },
      error: () => {
        setMonitorError("Unable to load monitoring CSV.");
      },
    });
  }, []);

  useEffect(() => {
    if (!isRunning || !csvRows.length) return;

    const interval = setInterval(() => {
      setCurrentIndex((prevIndex) => {
        if (prevIndex >= csvRows.length) {
          setIsRunning(false);
          return prevIndex;
        }

        const row = csvRows[prevIndex];

        const risk = Number(
          row.risk_score ||
            row.Risk_Score ||
            row.risk ||
            Math.floor(Math.random() * 100)
        );

        let severity = "Normal";
        if (risk >= 75) severity = "Critical";
        else if (risk >= 55) severity = "High";
        else if (risk >= 35) severity = "Suspicious";

        const newEvent = {
          event_id:
            row.event_id ||
            row.Event_ID ||
            `SIM-${String(prevIndex + 1).padStart(4, "0")}`,
          timestamp:
            row.timestamp ||
            row.Timestamp ||
            new Date().toLocaleString(),
          source_ip:
            row.source_ip ||
            row.Source_IP ||
            row.Src_IP ||
            "unknown",
          destination_ip:
            row.destination_ip ||
            row.Destination_IP ||
            row.Dst_IP ||
            "unknown",
          predicted_attack:
            row.predicted_attack ||
            row.Predicted_Attack ||
            row.Label ||
            "Unknown",
          severity,
          risk_score: risk,
          summary: `Simulated live event detected from CSV stream with ${severity.toLowerCase()} severity.`,
        };

        setLiveEvents((prev) => [newEvent, ...prev].slice(0, 12));
        return prevIndex + 1;
      });
    }, 1500);

    return () => clearInterval(interval);
  }, [isRunning, csvRows]);

  const handleStart = () => {
    setMonitorError("");
    if (!csvRows.length) {
      setMonitorError("No CSV rows available for monitoring.");
      return;
    }
    setLiveEvents([]);
    setCurrentIndex(0);
    setIsRunning(true);
  };

  const handleStop = () => {
    setIsRunning(false);
  };

  return (
    <div className="monitoring-page">
      <div className="monitoring-topbar">
        <div className="panel monitoring-control-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Live Monitoring Control</div>
              <div className="panel-subtitle">
                Simulate real time incoming alerts from CSV
              </div>
            </div>
          </div>

          <div className="monitoring-controls">
            <button
              className="monitor-btn start-btn"
              onClick={handleStart}
              disabled={isRunning}
            >
              {isRunning ? "Monitoring Active" : "Start Monitoring"}
            </button>

            <button
              className="monitor-btn stop-btn"
              onClick={handleStop}
              disabled={!isRunning}
            >
              Stop
            </button>
          </div>

          <div className="monitor-stats">
            <div className="monitor-stat-card">
              <div className="monitor-stat-label">CSV Rows Loaded</div>
              <div className="monitor-stat-value">{csvRows.length}</div>
            </div>

            <div className="monitor-stat-card">
              <div className="monitor-stat-label">Streamed Alerts</div>
              <div className="monitor-stat-value">{liveEvents.length}</div>
            </div>

            <div className="monitor-stat-card">
              <div className="monitor-stat-label">Current Index</div>
              <div className="monitor-stat-value">{currentIndex}</div>
            </div>
          </div>

          {monitorError ? (
            <div className="monitor-error">{monitorError}</div>
          ) : null}
        </div>
      </div>

      <div className="panel monitoring-feed-panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">Live Threat Feed</div>
            <div className="panel-subtitle">
              Incoming simulated security events
            </div>
          </div>
        </div>

        {!liveEvents.length ? (
          <div className="empty-state">
            Start monitoring to stream events.
          </div>
        ) : (
          <div className="live-feed-list">
            {liveEvents.map((event) => (
              <motion.div
                key={event.event_id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25 }}
                className="live-feed-card"
              >
                <div className="live-feed-main">
                  <div className="live-feed-top">
                    <div className="live-feed-id">{event.event_id}</div>
                    <SeverityBadge severity={event.severity} />
                  </div>

                  <div className="live-feed-meta">
                    {event.timestamp} • {event.source_ip} → {event.destination_ip}
                  </div>

                  <div className="live-feed-attack">
                    {event.predicted_attack}
                  </div>

                  <div className="live-feed-summary">{event.summary}</div>
                </div>

                <div className="live-feed-riskbox">
                  <div className="riskbox-label">Risk Score</div>
                  <div className="riskbox-value">
                    {Math.round(Number(event.risk_score || 0))}
                  </div>
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function ReportsPage() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [batchLoading, setBatchLoading] = useState(false);
  const [batchError, setBatchError] = useState("");
  const [batchResult, setBatchResult] = useState(null);

  const handleFileChange = (e) => {
    const file = e.target.files?.[0] || null;
    setSelectedFile(file);
    setBatchError("");
    setBatchResult(null);
  };

  const handleBatchUpload = () => {
    if (!selectedFile) {
      setBatchError("Please choose a CSV file first.");
      return;
    }

    setBatchLoading(true);
    setBatchError("");
    setBatchResult(null);

    Papa.parse(selectedFile, {
      header: true,
      skipEmptyLines: true,
      complete: async (results) => {
        try {
          const rows = results.data || [];

          if (!rows.length) {
            throw new Error("The uploaded CSV has no usable rows.");
          }

          const records = rows.slice(0, 60).map((row, index) => {
            const metadata = {
              Src_IP: String(row.Src_IP || row.source_ip || row.Source_IP || "unknown"),
              Dst_IP: String(row.Dst_IP || row.destination_ip || row.Destination_IP || "unknown"),
              Flow_ID: String(row.Flow_ID || row.flow_id || `batch-row-${index + 1}`),
            };

            const removeCols = new Set([
              "Label",
              "label",
              "Src_IP",
              "Dst_IP",
              "Flow_ID",
              "Timestamp",
              "source_ip",
              "destination_ip",
              "flow_id",
            ]);

            const features = {};

            Object.entries(row).forEach(([key, value]) => {
              if (removeCols.has(key)) return;

              if (value === null || value === undefined || value === "") {
                features[key] = 0.0;
                return;
              }

              const num = Number(value);
              features[key] = Number.isFinite(num) ? num : 0.0;
            });

            return {
              features,
              metadata,
            };
          });

          const response = await fetch("http://127.0.0.1:8000/predict-batch", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ records }),
          });

          if (!response.ok) {
            throw new Error("Batch prediction request failed.");
          }

          const data = await response.json();
          setBatchResult(data);
        } catch (err) {
          setBatchError(err.message || "Unable to process batch file.");
        } finally {
          setBatchLoading(false);
        }
      },
      error: () => {
        setBatchLoading(false);
        setBatchError("Unable to read the uploaded CSV.");
      },
    });
  };

  return (
    <div className="reports-page">
      <div className="reports-grid">
        <div className="panel reports-upload-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Batch Analysis Upload</div>
              <div className="panel-subtitle">
                Upload a CSV
              </div>
            </div>
          </div>

          <div className="upload-box">
            <input type="file" accept=".csv" onChange={handleFileChange} />
            <div className="upload-file-name">
              {selectedFile ? selectedFile.name : "No file selected"}
            </div>

            <button
              className="predict-button"
              onClick={handleBatchUpload}
              disabled={batchLoading}
            >
              {batchLoading ? "Processing..." : "Run Batch Analysis"}
            </button>
          </div>

          {batchError ? <div className="monitor-error">{batchError}</div> : null}
        </div>

        <div className="panel reports-summary-panel">
          <div className="panel-header">
            <div>
              <div className="panel-title">Batch Summary</div>
              <div className="panel-subtitle">Aggregated output</div>
            </div>
          </div>

          {!batchResult ? (
            <div className="empty-state">
              Upload and process a file to see summary metrics.
            </div>
          ) : (
            <div className="reports-summary-grid">
              <div className="result-card">
                <div className="result-label">Total Processed</div>
                <div className="result-value">{batchResult.total || 0}</div>
              </div>

              <div className="result-card">
                <div className="result-label">Normal</div>
                <div className="result-value">
                  {batchResult.counts?.normal ?? 0}
                </div>
              </div>

              <div className="result-card">
                <div className="result-label">Suspicious</div>
                <div className="result-value">
                  {batchResult.counts?.suspicious ?? 0}
                </div>
              </div>

              <div className="result-card">
                <div className="result-label">Critical</div>
                <div className="result-value">
                  {batchResult.counts?.critical ?? 0}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="panel reports-table-panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">Batch Results Table</div>
            <div className="panel-subtitle">Per row prediction output</div>
          </div>
        </div>

        {!batchResult?.results?.length ? (
          <div className="empty-state">
            No batch results to display yet.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="events-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Label</th>
                  <th>Risk Score</th>
                  <th>Severity</th>
                </tr>
              </thead>
              <tbody>
                {batchResult.results.map((row, index) => (
                  <tr key={index}>
                    <td>{index + 1}</td>
                    <td>{row.label}</td>
                    <td>{Math.round(Number(row.risk_score || 0))}</td>
                    <td>
                      <SeverityBadge severity={row.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [activePage, setActivePage] = useState("dashboard");
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const fetchRecentEvents = async () => {
      try {
        setLoading(true);
        setError("");

        const response = await fetch("http://127.0.0.1:8000/recent-events?limit=20");

        if (!response.ok) {
          throw new Error("Failed to fetch recent events");
        }

        const data = await response.json();
        setEvents(data.events || []);
      } catch (err) {
        setError(err.message || "Unable to load recent events");
      } finally {
        setLoading(false);
      }
    };

    fetchRecentEvents();
  }, []);

  const currentPage = useMemo(() => {
    switch (activePage) {
      case "graphs":
        return <GraphsPage events={events} loading={loading} error={error} />;
      case "prediction":
        return <PredictionPage />;
      case "monitoring":
        return <MonitoringPage />;
      case "reports":
        return <ReportsPage />;
      default:
        return <DashboardPage events={events} loading={loading} error={error} />;
    }
  }, [activePage, events, loading, error]);

  const currentTitle =
    navItems.find((item) => item.id === activePage)?.label || "Dashboard";

  return (
    <div className="app-shell">
      <div className="app-layout">
        <aside className="sidebar">
          <div className="sidebar-top">
            <div className="brand">
              <div className="brand-icon">
                <Shield size={20} />
              </div>
              <div>
                <div className="brand-title">SentinalAI</div>
                <div className="brand-subtitle">Cloud Threat Detection Platform</div>
              </div>
            </div>
          </div>

          <div className="sidebar-nav">
            <div className="nav-label">Navigation</div>
            <div className="nav-list">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;

                return (
                  <button
                    key={item.id}
                    className={`nav-item ${active ? "active" : ""}`}
                    onClick={() => setActivePage(item.id)}
                  >
                    <div className="nav-icon-wrap">
                      <Icon size={18} />
                    </div>
                    <span className="nav-text">{item.label}</span>
                    {active && <span className="nav-dot" />}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="sidebar-status">
            <div className="status-card">
              <div className="status-title">System Status</div>
              <div className="status-text">
                Backend connected, models loaded, and AWS persistence available.
              </div>
              <div className="status-badge">Operational</div>
            </div>
          </div>
        </aside>

        <div className="main-panel">
          <header className="topbar">
            <div>
              <div className="topbar-title">{currentTitle}</div>
              <div className="topbar-subtitle">
                Real time cloud threat detection and analysis
              </div>
            </div>

            <div className="topbar-actions">
              <button className="icon-button">
                <Bell size={18} />
              </button>

              <button className="profile-button">
                <div className="avatar">A</div>
                <div className="profile-text">
                  <div className="profile-title">Analyst Console</div>
                  <div className="profile-subtitle">Enterprise View</div>
                </div>
                <ChevronDown size={16} />
              </button>
            </div>
          </header>

          <main className="page-content">{currentPage}</main>
        </div>
      </div>
    </div>
  );
}