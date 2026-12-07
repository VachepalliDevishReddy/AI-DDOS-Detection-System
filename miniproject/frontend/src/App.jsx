import React, { useEffect, useState } from 'react';
import axios from 'axios';
import {
  Activity, ShieldAlert, ShieldCheck, Fingerprint, RefreshCw, Brain,
  LayoutDashboard, Radar, Network, Sparkles, Zap, Settings, Menu, X,
  ChevronRight, Server, CircleCheck, CircleDot, AlertTriangle, Gauge
} from 'lucide-react';
import './App.css';

const API_URL = 'http://localhost:5000';

const modules = [
  { id: 1, name: 'DDoS Detection', icon: ShieldAlert, accent: 'cyan' },
  { id: 2, name: 'Traffic Fingerprinting', icon: Fingerprint, accent: 'purple' },
  { id: 3, name: 'Behavioral Analytics', icon: Brain, accent: 'amber' },
  { id: 4, name: 'Predictive Detection', icon: Radar, status: 'planned', accent: 'blue' },
  { id: 5, name: 'Unified Threat Scoring', icon: Gauge, status: 'planned', accent: 'red' },
  { id: 6, name: 'Explainable AI', icon: Sparkles, status: 'planned', accent: 'violet' },
  { id: 7, name: 'Automated Response', icon: Zap, status: 'planned', accent: 'green' },
];

function StatusBadge({ status = 'ready', children }) {
  return <span className={`status-badge ${status}`}><span className="status-dot" />{children}</span>;
}

function MetricCard({ icon: Icon, label, value, subtext, accent = 'cyan' }) {
  return (
    <div className="metric-card">
      <div className={`metric-icon ${accent}`}><Icon size={19} /></div>
      <div className="metric-copy"><span>{label}</span><strong>{value}</strong><small>{subtext}</small></div>
    </div>
  );
}

function featureHelp(feature) {
  const help = {
    'ACK Flag Count': {
      description: 'Number of ACK flags in the flow.',
      placeholder: 'e.g. 0 or 1',
    },
    Init_Win_bytes_forward: {
      description: 'Initial forward TCP window size in bytes.',
      placeholder: 'e.g. 8192',
    },
    Inbound: {
      description: 'Numeric indicator for inbound traffic (0 or 1).',
      placeholder: 'e.g. 0 or 1',
    },
    'Flow Packets/s': {
      description: 'Packets transmitted per second.',
      placeholder: 'e.g. 150.5',
    },
    'Destination Port': {
      description: 'Destination port number.',
      placeholder: 'e.g. 80, 443, 53',
    },
  };
  return help[feature] || {
    description: 'Numeric value required by the active model.',
    placeholder: 'Enter numeric value',
  };
}

export default function App() {
  const [fingerprintData, setFingerprintData] = useState({
    'ACK Flag Count': 0,
    'Flow Duration': 20902.5,
    'Total Length of Fwd Packets': 74,
    'Fwd Packet Length Mean': 32,
    'Flow Packets/s': 150.5,
    'Destination Port': 80,
    'Init_Win_bytes_forward': 246,
  });
  const [behaviorData, setBehaviorData] = useState({ flow_packets_history: '150,160,170,180,190' });
  const [result, setResult] = useState(null);
  const [fingerprintResult, setFingerprintResult] = useState(null);
  const [behaviorResult, setBehaviorResult] = useState(null);
  const [featureNames, setFeatureNames] = useState([]);
  const [featureValues, setFeatureValues] = useState({});
  const [featureLoading, setFeatureLoading] = useState(true);
  const [featureLoadError, setFeatureLoadError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [fingerprintLoading, setFingerprintLoading] = useState(false);
  const [behaviorLoading, setBehaviorLoading] = useState(false);
  const [error, setError] = useState(null);
  const [fingerprintError, setFingerprintError] = useState(null);
  const [behaviorError, setBehaviorError] = useState(null);
  const [moduleHealth, setModuleHealth] = useState({
    api: 'checking',
    ddos: 'checking',
    fingerprint: 'checking',
    behavior: 'checking',
  });
  const [activeView, setActiveView] = useState('overview');
  const [mobileMenu, setMobileMenu] = useState(false);

  useEffect(() => {
    let active = true;

    const loadHealth = async () => {
      const requests = await Promise.allSettled([
        axios.get(`${API_URL}/health`),
        axios.get(`${API_URL}/fingerprint/health`),
        axios.get(`${API_URL}/behavior/health`),
      ]);

      if (!active) return;

      const responseData = requests.map(request => (
        request.status === 'fulfilled'
          ? request.value.data
          : request.reason?.response?.data
      ));
      const apiReachable = requests.some(request => (
        request.status === 'fulfilled' || Boolean(request.reason?.response)
      ));
      const [ddosHealth, fingerprintHealth, behaviorHealth] = responseData;

      setModuleHealth({
        api: apiReachable ? 'connected' : 'unavailable',
        ddos: typeof ddosHealth?.model_loaded === 'boolean'
          ? ddosHealth.model_loaded ? 'ready' : 'degraded'
          : 'unavailable',
        fingerprint: requests[1].status === 'fulfilled'
          && requests[1].value.status >= 200
          && requests[1].value.status < 300
          && fingerprintHealth?.status === 'ready'
          ? 'ready'
          : 'unavailable',
        behavior: requests[2].status === 'fulfilled'
          && requests[2].value.status >= 200
          && requests[2].value.status < 300
          && behaviorHealth?.status === 'ready'
          ? 'ready'
          : 'unavailable',
      });
    };

    loadHealth();
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let active = true;

    const loadFeatures = async () => {
      setFeatureLoading(true);
      setFeatureLoadError(null);
      try {
        const response = await axios.get(`${API_URL}/predict/features`);
        const features = response.data?.features;
        if (
          response.data?.status !== 'success' ||
          !Array.isArray(features) ||
          response.data?.feature_count !== 5 ||
          features.length !== response.data.feature_count ||
          new Set(features).size !== features.length ||
          features.some(feature => typeof feature !== 'string')
        ) {
          throw new Error('Model feature API returned an invalid response.');
        }
        if (active) {
          setFeatureNames(features);
          setFeatureValues(Object.fromEntries(features.map(feature => [feature, ''])));
        }
      } catch (err) {
        if (active) {
          setFeatureNames([]);
          setFeatureValues({});
          setFeatureLoadError(
            err.response?.data?.error ||
            err.message ||
            'Unable to load the trained model feature list.'
          );
        }
      } finally {
        if (active) setFeatureLoading(false);
      }
    };

    loadFeatures();
    return () => { active = false; };
  }, []);

  const handleFeatureInputChange = e => {
    setFeatureValues(values => ({ ...values, [e.target.name]: e.target.value }));
  };
  const handleFingerprintInputChange = e => setFingerprintData({ ...fingerprintData, [e.target.name]: parseFloat(e.target.value) || 0 });
  const handleBehaviorInputChange = e => setBehaviorData({ ...behaviorData, [e.target.name]: e.target.value });

  const handlePredict = async e => {
    e.preventDefault();
    setError(null);
    setResult(null);
    const invalidFields = featureNames.filter(feature => {
      const value = featureValues[feature];
      return value === undefined || value.trim() === '' || !Number.isFinite(Number(value));
    });
    if (invalidFields.length) {
      setError(`Enter a valid numeric value for every model feature. Missing or invalid: ${invalidFields.join(', ')}`);
      return;
    }

    setLoading(true); setError(null); setResult(null);
    try {
      const payload = Object.fromEntries(
        featureNames.map(feature => [feature, Number(featureValues[feature])])
      );
      const response = await axios.post(`${API_URL}/predict`, payload);
      const prediction = response.data?.results?.[0];
      if (
        response.data?.status !== 'success' ||
        !prediction ||
        !['Attack', 'Benign'].includes(prediction.prediction) ||
        !Number.isFinite(prediction.confidence) ||
        ![0, 1].includes(prediction.class_code) ||
        prediction.confidence < 0 ||
        prediction.confidence > 100
      ) {
        throw new Error('DDoS API returned an invalid prediction response.');
      }
      setResult(prediction);
    } catch (err) {
      setError(
        err.response?.data?.error ||
        err.message ||
        'Unable to connect to the DDoS analysis API.'
      );
    }
    finally { setLoading(false); }
  };

  const handleFingerprint = async e => {
    e.preventDefault(); setFingerprintLoading(true); setFingerprintError(null); setFingerprintResult(null);
    try {
      const response = await axios.post(`${API_URL}/fingerprint`, fingerprintData);
      const fingerprint = response.data?.results?.[0];
      if (
        response.data?.status !== 'success' ||
        !fingerprint ||
        !Number.isFinite(fingerprint.anomaly_score) ||
        !Number.isFinite(fingerprint.threshold) ||
        typeof fingerprint.classification !== 'string' ||
        !fingerprint.feature_deviations ||
        typeof fingerprint.feature_deviations !== 'object' ||
        Array.isArray(fingerprint.feature_deviations)
      ) {
        throw new Error('Fingerprint API returned an invalid analysis response.');
      }
      setFingerprintResult(fingerprint);
    } catch (err) { setFingerprintError(err.response?.data?.error || err.message || 'Failed to connect to fingerprinting API.'); }
    finally { setFingerprintLoading(false); }
  };

  const handleBehavior = async e => {
    e.preventDefault(); setBehaviorLoading(true); setBehaviorError(null); setBehaviorResult(null);
    try {
      const entries = behaviorData.flow_packets_history.split(',');
      if (entries.some(value => !value.trim())) {
        throw new Error('Flow packet history entries cannot be empty.');
      }
      const history = entries.map(v => Number(v.trim()));
      if (history.length < 2 || history.some(v => !Number.isFinite(v))) throw new Error('Enter at least two valid numeric flow rates separated by commas.');
      const response = await axios.post(`${API_URL}/behavior`, { flow_packets_history: history });
      const behavior = response.data?.results?.[0];
      if (
        response.data?.status !== 'success' ||
        !behavior ||
        !Number.isFinite(behavior.behavior_score) ||
        typeof behavior.classification !== 'string' ||
        typeof behavior.trend !== 'string' ||
        typeof behavior.burst_detected !== 'boolean' ||
        !Number.isFinite(behavior.persistence) ||
        !Number.isFinite(behavior.escalation) ||
        !Number.isFinite(behavior.average_flow_packets) ||
        !Number.isFinite(behavior.maximum_flow_packets) ||
        !Number.isFinite(behavior.observations)
      ) {
        throw new Error('Behavior API returned an invalid analysis response.');
      }
      setBehaviorResult(behavior);
    } catch (err) { setBehaviorError(err.response?.data?.error || err.message || 'Failed to connect to behavioral analytics API.'); }
    finally { setBehaviorLoading(false); }
  };

  const moduleStatuses = {
    1: moduleHealth.ddos,
    2: moduleHealth.fingerprint,
    3: moduleHealth.behavior,
  };
  const readyCount = Object.values(moduleStatuses).filter(status => status === 'ready').length;
  const threatState = result?.prediction === 'Attack'
    ? 'HIGH RISK'
    : fingerprintResult?.classification === 'Anomalous' || behaviorResult?.classification === 'High Risk'
      ? 'SUSPICIOUS'
      : moduleHealth.api === 'unavailable'
        ? 'API UNAVAILABLE'
        : moduleHealth.ddos === 'degraded' || moduleHealth.ddos === 'unavailable'
          ? 'M1 UNAVAILABLE'
          : 'MONITORING';
  const threatClass = threatState === 'HIGH RISK'
    ? 'danger'
    : threatState === 'SUSPICIOUS' || threatState.includes('UNAVAILABLE')
      ? 'warning'
      : 'neutral';

  const scrollTo = id => {
    setActiveView(id); setMobileMenu(false);
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="soc-app">
      <div className="background-grid" />
      <aside className={`sidebar ${mobileMenu ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={23} /></div>
          <div><strong>Sentinel AI</strong><span>Threat Intelligence</span></div>
          <button className="mobile-close" onClick={() => setMobileMenu(false)}><X size={20} /></button>
        </div>
        <div className="sidebar-section-label">MONITORING</div>
        <nav className="sidebar-nav">
          <button className={activeView === 'overview' ? 'active' : ''} onClick={() => scrollTo('overview')}><LayoutDashboard size={18} /><span>Overview</span></button>
          <button className={activeView === 'analysis' ? 'active' : ''} onClick={() => scrollTo('analysis')}><Radar size={18} /><span>Threat Analysis</span></button>
        </nav>
        <div className="sidebar-section-label">SECURITY MODULES</div>
        <nav className="sidebar-nav module-nav">
          {modules.map(m => { const Icon = m.icon; const status = moduleStatuses[m.id] || 'planned'; return <button key={m.id} onClick={() => scrollTo(`module-${m.id}`)}><Icon size={17} /><span>M{m.id} · {m.name}</span><span className={`nav-status ${status === 'ready' ? 'ready' : 'planned'}`} /></button>; })}
        </nav>
        <div className="sidebar-bottom">
          <div className="sidebar-system"><div className="system-pulse"><span /></div><div><strong>Backend API</strong><span>localhost:5000</span></div></div>
          <button className="settings-button"><Settings size={17} />Settings</button>
        </div>
      </aside>
      {mobileMenu && <button className="mobile-overlay" onClick={() => setMobileMenu(false)} />}

      <main className="main-content">
        <header className="topbar">
          <button className="mobile-menu-button" onClick={() => setMobileMenu(true)}><Menu size={21} /></button>
          <div className="breadcrumb"><span>Security Center</span><ChevronRight size={15} /><strong>{activeView === 'overview' ? 'Overview' : 'Analysis'}</strong></div>
          <div className="topbar-actions"><StatusBadge status={moduleHealth.api === 'connected' ? 'ready' : 'planned'}>{moduleHealth.api === 'connected' ? 'Backend Reachable' : moduleHealth.api === 'checking' ? 'Checking API' : 'API Unavailable'}</StatusBadge><div className="server-indicator"><Server size={16} /><span>{moduleHealth.api === 'connected' ? 'API Connected' : moduleHealth.api === 'checking' ? 'Checking...' : 'API Unavailable'}</span></div></div>
        </header>

        <div className="page">
          <section id="overview" className="hero-section">
            <div><div className="eyebrow"><Activity size={14} />AI-POWERED SECURITY OPERATIONS</div><h1>Security Overview</h1><p>Multi-layer analysis for DDoS detection, traffic behaviour and evolving network threats.</p></div>
            <div className={`overall-state ${threatClass}`}><span className="state-label">CURRENT SECURITY STATE</span><strong>{threatState}</strong><small>Based on available module results</small></div>
          </section>

          <section className="metrics-grid">
            <MetricCard icon={Gauge} label="Unified Threat Score" value="--" subtext="Module 5 not implemented" />
            <MetricCard icon={ShieldAlert} label="DDoS Detection" value={result ? result.prediction : '--'} subtext={result ? `${result.confidence}% confidence` : 'Awaiting analysis'} accent={result?.prediction === 'Attack' ? 'red' : 'cyan'} />
            <MetricCard icon={Network} label="Active Modules" value={`${readyCount}/3`} subtext="Implemented modules reporting ready" accent="purple" />
            <MetricCard icon={CircleCheck} label="System Status" value={moduleHealth.api === 'connected' ? 'ONLINE' : moduleHealth.api === 'checking' ? 'CHECKING' : 'OFFLINE'} subtext={moduleHealth.api === 'connected' ? 'Flask API reachable' : 'Flask API health unavailable'} accent={moduleHealth.api === 'connected' ? 'green' : 'amber'} />
          </section>

          <section id="analysis" className="content-section">
            <div className="section-heading"><div><span className="section-kicker">SECURITY PIPELINE</span><h2>Threat Analysis</h2><p>Live status of the seven-module security architecture.</p></div><StatusBadge>{readyCount} modules ready</StatusBadge></div>
            <div className="pipeline-card">
              {modules.map((m, i) => { const Icon = m.icon; const status = moduleStatuses[m.id] || 'planned'; const statusLabel = status === 'ready' ? 'READY' : status === 'degraded' ? 'DEGRADED' : status === 'unavailable' ? 'UNAVAILABLE' : status === 'checking' ? 'CHECKING' : 'PLANNED'; return <React.Fragment key={m.id}><div className="module-status-row"><div className={`module-icon ${m.accent}`}><Icon size={17} /></div><div className="module-status-copy"><span>Module {m.id}</span><strong>{m.name}</strong></div><StatusBadge status={status === 'ready' ? 'ready' : 'planned'}>{statusLabel}</StatusBadge></div>{i < modules.length - 1 && <div className="pipeline-connector"><ChevronRight size={14} /></div>}</React.Fragment>; })}
            </div>
          </section>

          <section className="analysis-grid">
            <div className="analysis-panel">
              <div className="panel-heading"><div><span className="section-kicker">CURRENT EVIDENCE</span><h3>Security Signals</h3></div><Activity size={19} /></div>
              <div className="signal-list">
                <div className="signal-row"><div className="signal-icon cyan"><ShieldAlert size={16} /></div><div><strong>DDoS Detection</strong><span>{result ? `Classification: ${result.prediction}` : 'No prediction submitted yet'}</span></div><b>{result ? `${result.confidence}%` : '--'}</b></div>
                <div className="signal-row"><div className="signal-icon purple"><Fingerprint size={16} /></div><div><strong>Fingerprinting</strong><span>{fingerprintResult ? fingerprintResult.classification : 'No fingerprint analysis yet'}</span></div><b>{fingerprintResult ? fingerprintResult.anomaly_score : '--'}</b></div>
                <div className="signal-row"><div className="signal-icon amber"><Brain size={16} /></div><div><strong>Behavioral Analytics</strong><span>{behaviorResult ? behaviorResult.classification : 'No behaviour analysis yet'}</span></div><b>{behaviorResult ? behaviorResult.behavior_score : '--'}</b></div>
              </div>
            </div>
            <div className="analysis-panel">
              <div className="panel-heading"><div><span className="section-kicker">THREAT ASSESSMENT</span><h3>Current State</h3></div>{threatState === 'HIGH RISK' ? <ShieldAlert className="heading-danger" size={21} /> : <ShieldCheck className="heading-safe" size={21} />}</div>
              <div className={`assessment ${threatClass}`}><div className="assessment-ring"><span>{threatState === 'MONITORING' ? '--' : '!'}</span></div><div><strong>{threatState}</strong><p>Unified threat scoring will be enabled when Module 5 is implemented.</p></div></div>
              <div className="assessment-note"><AlertTriangle size={15} /><span>The current state is derived only from modules that have returned results.</span></div>
            </div>
          </section>

          <section id="module-1" className="module-section">
            <ModuleHeader number="01" accent="cyan" kicker="CORE DETECTION" title="DDoS Detection" description="Enter a complete network-flow record and analyze it using the trained Random Forest." status={moduleHealth.ddos} />
            <div className="module-layout">
              <form className="form-panel feature-form" onSubmit={handlePredict}>
                <PanelTitle title="Network-Flow Inputs" sub="Five features used by the Module 1 model." icon={<Network size={19} />} />
                <p className="feature-form-intro">Enter the five selected network-flow features and submit them directly to the Random Forest. Prediction confidence is not the same as model accuracy; this prototype does not capture live traffic.</p>
                {featureLoading && <div className="feature-loading"><RefreshCw className="spin" size={17} />Loading required model features...</div>}
                {featureLoadError && <div className="error-box">{featureLoadError}</div>}
                {!featureLoading && !featureLoadError && (
                  <div className="input-grid feature-grid">
                    {featureNames.map(feature => {
                      const help = featureHelp(feature);
                      return (
                        <label className="field" key={feature}>
                          <span>{feature}</span>
                          <input
                            type="number"
                            step="any"
                            name={feature}
                            value={featureValues[feature] ?? ''}
                            onChange={handleFeatureInputChange}
                            placeholder={help.placeholder}
                            disabled={loading}
                          />
                          <small>{help.description}</small>
                        </label>
                      );
                    })}
                  </div>
                )}
                {error && <div className="error-box" role="alert">{error}</div>}
                <button className="primary-button cyan-button" disabled={loading || featureLoading || Boolean(featureLoadError) || featureNames.length !== 5}>
                  {loading ? <RefreshCw className="spin" size={18} /> : <ShieldAlert size={18} />}
                  {loading ? 'Analyzing Traffic...' : 'Run DDoS Analysis'}
                </button>
              </form>
              <ResultPanel title="Detection Result" sub="Latest Module 1 response">
                {result ? (
                  <ResultState type={result.prediction === 'Attack' ? 'danger' : 'safe'} icon={result.prediction === 'Attack' ? <ShieldAlert size={36} /> : <ShieldCheck size={36} />} label="Prediction" value={result.prediction} sub={`Confidence ${result.confidence}%`} />
                ) : (
                  <EmptyState icon={<CircleDot size={28} />} title={error ? 'Analysis error' : 'Awaiting analysis'} text={error || 'Enter a complete network-flow record and run DDoS analysis to see the result here.'} />
                )}
                <div className="prediction-details">
                  {result && <div className="prediction-detail"><span>Prediction</span><strong>{result.prediction}</strong></div>}
                  {result && <div className="prediction-detail"><span>Confidence</span><strong>{result.confidence}%</strong></div>}
                  {result && <div className="prediction-detail"><span>Class code</span><strong>{result.class_code}</strong></div>}
                  <div className="prediction-detail"><span>Status</span><strong className={result ? 'result-status-success' : error ? 'result-status-error' : ''}>{result ? 'Success' : error ? 'Error' : 'Awaiting input'}</strong></div>
                </div>
              </ResultPanel>
            </div>
          </section>

          <section id="module-2" className="module-section">
            <ModuleHeader number="02" accent="purple" kicker="TRAFFIC FINGERPRINT" title="Device / Traffic Fingerprinting" description="Compare observed flow characteristics against the benign baseline." status={moduleHealth.fingerprint} />
            <div className="module-layout">
              <form className="form-panel" onSubmit={handleFingerprint}><PanelTitle title="Fingerprint Features" sub="Current prototype threshold: 38" icon={<Fingerprint size={19} />} /><div className="input-grid">{Object.keys(fingerprintData).map(key => <label className="field" key={key}><span>{key}</span><input type="number" name={key} value={fingerprintData[key]} onChange={handleFingerprintInputChange} /></label>)}</div>{fingerprintError && <div className="error-box">{fingerprintError}</div>}<button className="primary-button purple-button" disabled={fingerprintLoading}>{fingerprintLoading ? <RefreshCw className="spin" size={18} /> : <Fingerprint size={18} />}{fingerprintLoading ? 'Analyzing Fingerprint...' : 'Run Fingerprint Analysis'}</button></form>
              <ResultPanel title="Fingerprint Result" sub="Deviation from benign traffic baseline">{fingerprintResult ? <ResultState type={fingerprintResult.classification === 'Anomalous' ? 'danger' : 'safe'} icon={fingerprintResult.classification === 'Anomalous' ? <ShieldAlert size={36} /> : <ShieldCheck size={36} />} label="Fingerprint Classification" value={fingerprintResult.classification} sub={`Anomaly Score ${fingerprintResult.anomaly_score}`} /> : <EmptyState icon={<Fingerprint size={28} />} title="Awaiting fingerprint analysis" text="The anomaly result will appear here." />}</ResultPanel>
            </div>
            {fingerprintResult && <div className="detail-card"><div className="detail-card-heading"><h3>Feature Deviation Analysis</h3><span>Raw deviations returned by the backend</span></div><div className="deviation-grid">{Object.entries(fingerprintResult.feature_deviations || {}).map(([feature, value]) => <div className="deviation-item" key={feature}><span>{feature}</span><strong>{value}</strong></div>)}</div></div>}
          </section>

          <section id="module-3" className="module-section">
            <ModuleHeader number="03" accent="amber" kicker="TEMPORAL ANALYSIS" title="Behavioral Analytics" description="Analyze traffic rate changes, bursts, persistence and escalation." status={moduleHealth.behavior} />
            <div className="module-layout">
              <form className="form-panel" onSubmit={handleBehavior}><PanelTitle title="Traffic History" sub="Enter flow packet rates in chronological order." icon={<Brain size={19} />} /><label className="field field-full"><span>Flow Packets/s History</span><input type="text" name="flow_packets_history" value={behaviorData.flow_packets_history} onChange={handleBehaviorInputChange} placeholder="150,160,170,180,190" /><small>Example: 150,160,170,180,190</small></label>{behaviorError && <div className="error-box">{behaviorError}</div>}<button className="primary-button amber-button" disabled={behaviorLoading}>{behaviorLoading ? <RefreshCw className="spin" size={18} /> : <Brain size={18} />}{behaviorLoading ? 'Analyzing Behavior...' : 'Run Behavioral Analysis'}</button></form>
              <ResultPanel title="Behavior Result" sub="Trend and anomaly indicators">{behaviorResult ? <ResultState type={behaviorResult.classification === 'High Risk' ? 'danger' : behaviorResult.classification === 'Suspicious' ? 'warning' : 'safe'} icon={behaviorResult.classification === 'Normal' ? <ShieldCheck size={36} /> : <ShieldAlert size={36} />} label="Behavioral Classification" value={behaviorResult.classification} sub={`Behavior Score ${behaviorResult.behavior_score}`} /> : <EmptyState icon={<Brain size={28} />} title="Awaiting behavioral analysis" text="Submit a traffic history to analyze behaviour over time." />}</ResultPanel>
            </div>
            {behaviorResult && <div className="detail-card"><div className="detail-card-heading"><h3>Behavior Signals</h3><span>Indicators returned by Module 3</span></div><div className="behavior-metrics">{[['Trend', behaviorResult.trend], ['Burst Detection', behaviorResult.burst_detected ? 'Yes' : 'No'], ['Persistence', `${behaviorResult.persistence}%`], ['Escalation', `${behaviorResult.escalation}%`], ['Average Flow', behaviorResult.average_flow_packets], ['Maximum Flow', behaviorResult.maximum_flow_packets], ['Observations', behaviorResult.observations]].map(([label, value]) => <div className="behavior-metric" key={label}><span>{label}</span><strong>{value}</strong></div>)}</div></div>}
          </section>

          {modules.slice(3).map(m => { const Icon = m.icon; return <section id={`module-${m.id}`} className="module-section" key={m.id}><ModuleHeader number={`0${m.id}`} accent={m.accent} kicker="NEXT DEVELOPMENT PHASE" title={m.name} description="This module is part of the final seven-module mini-project architecture." planned /><div className="future-card"><div className={`future-icon ${m.accent}`}><Icon size={28} /></div><div><h3>Module {m.id} is not implemented yet</h3><p>The dashboard is already prepared for this module. Its real backend output will replace this placeholder when implementation begins.</p></div></div></section>; })}

          <footer className="footer"><div><strong>Sentinel AI</strong><span>AI-Powered Multi-Layer Cybersecurity Threat Detection System</span></div><span>Mini-project prototype · {readyCount}/3 implemented modules ready; Modules 4–7 planned</span></footer>
        </div>
      </main>
    </div>
  );
}

function ModuleHeader({ number, accent, kicker, title, description, planned = false, status = 'ready' }) {
  const currentStatus = planned ? 'planned' : status;
  const statusLabel = currentStatus === 'ready' ? 'READY' : currentStatus === 'degraded' ? 'DEGRADED' : currentStatus === 'unavailable' ? 'UNAVAILABLE' : currentStatus === 'checking' ? 'CHECKING' : 'PLANNED';
  return <div className="module-section-heading"><div className={`module-number ${accent}`}>{number}</div><div><span className="section-kicker">{kicker}</span><h2>{title}</h2><p>{description}</p></div><StatusBadge status={currentStatus === 'ready' ? 'ready' : 'planned'}>{statusLabel}</StatusBadge></div>;
}

function PanelTitle({ title, sub, icon }) {
  return <div className="panel-heading"><div><h3>{title}</h3><span>{sub}</span></div>{icon}</div>;
}

function ResultPanel({ title, sub, children }) {
  return <div className="result-panel"><PanelTitle title={title} sub={sub} />{children}</div>;
}

function ResultState({ type, icon, label, value, sub }) {
  return <div className={`result-state ${type}`}>{icon}<span>{label}</span><strong>{value}</strong><small>{sub}</small></div>;
}

function EmptyState({ icon, title, text }) {
  return <div className="empty-state">{icon}<strong>{title}</strong><span>{text}</span></div>;
}
