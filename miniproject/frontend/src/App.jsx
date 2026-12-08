import React, { useEffect, useState } from 'react';
import axios from 'axios';
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  Fingerprint,
  RefreshCw,
  Brain,
  LayoutDashboard,
  Radar,
  Network,
  Sparkles,
  Zap,
  Settings,
  Menu,
  X,
  ChevronRight,
  Server,
  CircleCheck,
  CircleDot,
  AlertTriangle,
  Gauge
} from 'lucide-react';

import './App.css';

const API_URL = 'http://localhost:5000';

const modules = [
  {
    id: 1,
    name: 'DDoS Detection',
    icon: ShieldAlert,
    accent: 'cyan'
  },
  {
    id: 2,
    name: 'Traffic Fingerprinting',
    icon: Fingerprint,
    accent: 'purple'
  },
  {
    id: 3,
    name: 'Behavioral Analytics',
    icon: Brain,
    accent: 'amber'
  },
  {
    id: 4,
    name: 'Predictive Detection',
    icon: Radar,
    accent: 'blue'
  },
  {
    id: 5,
    name: 'Unified Threat Scoring',
    icon: Gauge,
    accent: 'red'
  },
  {
    id: 6,
    name: 'Explainable AI',
    icon: Sparkles,
    accent: 'violet'
  },
  {
    id: 7,
    name: 'Automated Response',
    icon: Zap,
    accent: 'green'
  }
];

const demoPredictiveHistory = Array.from(
  { length: 10 },
  (_, index) => ({
    'Flow Duration': Math.max(
      3000,
      20000 - index * 1800
    ),
    'Total Fwd Packets': 2 + index,
    'Total Backward Packets': 1,
    'Total Length of Fwd Packets':
      74 + index * 36,
    'Total Length of Bwd Packets': 40,
    'Flow Bytes/s': 3500 + index * 14000,
    'Flow Packets/s': 100 + index * 380,
    'Flow IAT Mean': Math.max(
      300,
      20000 / (index + 1)
    ),
    'Fwd Packets/s': 80 + index * 320,
    'Bwd Packets/s': 20 + index * 35,
    'ACK Flag Count': 0,
    'SYN Flag Count': 1,
    'RST Flag Count': 0,
    'Average Packet Size': 40,
    'Init_Win_bytes_forward': 246,
    'Init_Win_bytes_backward': -1,
    Inbound: 0,
    'Destination Port': 80
  })
);

function StatusBadge({
  status = 'ready',
  children
}) {
  return React.createElement(
    'span',
    {
      className:
        'status-badge ' + status
    },
    React.createElement('span', {
      className: 'status-dot'
    }),
    children
  );
}

function MetricCard({
  icon: Icon,
  label,
  value,
  subtext,
  accent = 'cyan'
}) {
  return (
    <div className="metric-card">
      <div
        className={
          'metric-icon ' + accent
        }
      >
        <Icon size={19} />
      </div>

      <div className="metric-copy">
        <span>{label}</span>
        <strong>{value}</strong>
        <small>{subtext}</small>
      </div>
    </div>
  );
}

function ModuleHeader({
  number,
  accent,
  kicker,
  title,
  description,
  status = 'ready',
  planned = false
}) {
  const actualStatus = planned
    ? 'planned'
    : status;

  const label =
    actualStatus === 'ready'
      ? 'READY'
      : actualStatus === 'degraded'
        ? 'DEGRADED'
        : actualStatus === 'unavailable'
          ? 'UNAVAILABLE'
          : actualStatus === 'checking'
            ? 'CHECKING'
            : 'PLANNED';

  return (
    <div className="module-section-heading">
      <div
        className={
          'module-number ' + accent
        }
      >
        {number}
      </div>

      <div>
        <span className="section-kicker">
          {kicker}
        </span>

        <h2>{title}</h2>

        <p>{description}</p>
      </div>

      <StatusBadge
        status={
          actualStatus === 'ready'
            ? 'ready'
            : 'planned'
        }
      >
        {label}
      </StatusBadge>
    </div>
  );
}

function PanelTitle({
  title,
  sub,
  icon
}) {
  return (
    <div className="panel-heading">
      <div>
        <h3>{title}</h3>
        <span>{sub}</span>
      </div>

      {icon}
    </div>
  );
}

function ResultPanel({
  title,
  sub,
  children
}) {
  return (
    <div className="result-panel">
      <PanelTitle
        title={title}
        sub={sub}
      />

      {children}
    </div>
  );
}

function ResultState({
  type,
  icon,
  label,
  value,
  sub
}) {
  return (
    <div
      className={
        'result-state ' + type
      }
    >
      {icon}

      <span>{label}</span>

      <strong>{value}</strong>

      <small>{sub}</small>
    </div>
  );
}

function EmptyState({
  icon,
  title,
  text
}) {
  return (
    <div className="empty-state">
      {icon}

      <strong>{title}</strong>

      <span>{text}</span>
    </div>
  );
}

function ScorePreview({
  label,
  value
}) {
  return (
    <div className="prediction-detail">
      <span>{label}</span>

      <strong>
        {value === null ||
        value === undefined ||
        !Number.isFinite(Number(value))
          ? '--'
          : Number(value).toFixed(2)}
      </strong>
    </div>
  );
}

function App() {
  const [fingerprintData, setFingerprintData] =
    useState({
      'ACK Flag Count': 0,
      'Flow Duration': 20902.5,
      'Total Length of Fwd Packets': 74,
      'Fwd Packet Length Mean': 32,
      'Flow Packets/s': 150.5,
      'Destination Port': 80,
      'Init_Win_bytes_forward': 246
    });

  const [behaviorData, setBehaviorData] =
    useState({
      flow_packets_history:
        '150,160,170,180,190'
    });

  const [featureNames, setFeatureNames] =
    useState([]);

  const [featureValues, setFeatureValues] =
    useState({});

  const [ddosResult, setDdosResult] =
    useState(null);

  const [
    fingerprintResult,
    setFingerprintResult
  ] = useState(null);

  const [
    behaviorResult,
    setBehaviorResult
  ] = useState(null);

  const [
    predictiveResult,
    setPredictiveResult
  ] = useState(null);

  const [
    unifiedResult,
    setUnifiedResult
  ] = useState(null);

  const [
    explanationResult,
    setExplanationResult
  ] = useState(null);

  const [
    responseResult,
    setResponseResult
  ] = useState(null);

  const [
    featureLoading,
    setFeatureLoading
  ] = useState(true);

  const [loading, setLoading] =
    useState(false);

  const [
    fingerprintLoading,
    setFingerprintLoading
  ] = useState(false);

  const [
    behaviorLoading,
    setBehaviorLoading
  ] = useState(false);

  const [
    predictiveLoading,
    setPredictiveLoading
  ] = useState(false);

  const [
    unifiedLoading,
    setUnifiedLoading
  ] = useState(false);

  const [
    explainLoading,
    setExplainLoading
  ] = useState(false);

  const [
    responseLoading,
    setResponseLoading
  ] = useState(false);

  const [error, setError] =
    useState(null);

  const [
    fingerprintError,
    setFingerprintError
  ] = useState(null);

  const [
    behaviorError,
    setBehaviorError
  ] = useState(null);

  const [
    predictiveError,
    setPredictiveError
  ] = useState(null);

  const [
    unifiedError,
    setUnifiedError
  ] = useState(null);

  const [
    explainError,
    setExplainError
  ] = useState(null);

  const [
    responseError,
    setResponseError
  ] = useState(null);

  const [
    featureError,
    setFeatureError
  ] = useState(null);

  const [
    moduleHealth,
    setModuleHealth
  ] = useState({
    api: 'checking',
    ddos: 'checking',
    fingerprint: 'checking',
    behavior: 'checking',
    predictive: 'checking',
    unified: 'checking',
    explainable: 'checking',
    response: 'checking'
  });

  const [
    activeView,
    setActiveView
  ] = useState('overview');

  const [
    mobileMenu,
    setMobileMenu
  ] = useState(false);

  useEffect(() => {
    let mounted = true;

    const loadHealth = async () => {
      const requests =
        await Promise.allSettled([
          axios.get(API_URL + '/health'),
          axios.get(
            API_URL +
              '/fingerprint/health'
          ),
          axios.get(
            API_URL +
              '/behavior/health'
          ),
          axios.get(
            API_URL +
              '/predictive/health'
          ),
          axios.get(
            API_URL +
              '/unified-score/health'
          ),
          axios.get(
            API_URL +
              '/explain/health'
          ),
          axios.get(
            API_URL +
              '/response/health'
          )
        ]);

      if (!mounted) return;

      const apiResponse =
        requests[0];

      const fingerprintResponse =
        requests[1];

      const behaviorResponse =
        requests[2];

      const predictiveResponse =
        requests[3];

      const unifiedResponse =
        requests[4];

      const explainResponse =
        requests[5];

      const responseHealthResponse =
        requests[6];

      setModuleHealth({
        api:
          apiResponse.status ===
          'fulfilled'
            ? 'connected'
            : 'unavailable',

        ddos:
          apiResponse.status ===
            'fulfilled' &&
          apiResponse.value.data
            ?.model_loaded !== false
            ? 'ready'
            : 'unavailable',

        fingerprint:
          fingerprintResponse.status ===
            'fulfilled' &&
          fingerprintResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable',

        behavior:
          behaviorResponse.status ===
            'fulfilled' &&
          behaviorResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable',

        predictive:
          predictiveResponse.status ===
            'fulfilled' &&
          predictiveResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable',

        unified:
          unifiedResponse.status ===
            'fulfilled' &&
          unifiedResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable',

        explainable:
          explainResponse.status ===
            'fulfilled' &&
          explainResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable',

        response:
          responseHealthResponse.status ===
            'fulfilled' &&
          responseHealthResponse.value
            .data?.status === 'ready'
            ? 'ready'
            : 'unavailable'
      });
    };

    loadHealth();

    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    let mounted = true;

    const loadFeatures =
      async () => {
        setFeatureLoading(true);
        setFeatureError(null);

        try {
          const response =
            await axios.get(
              API_URL +
                '/predict/features'
            );

          const features =
            response.data?.features;

          if (
            response.data?.status !==
              'success' ||
            !Array.isArray(features) ||
            features.length !== 5
          ) {
            throw new Error(
              'Invalid DDoS model feature response.'
            );
          }

          if (mounted) {
            setFeatureNames(features);

            setFeatureValues(
              Object.fromEntries(
                features.map(feature => [
                  feature,
                  ''
                ])
              )
            );
          }
        } catch (err) {
          if (mounted) {
            setFeatureError(
              err.response?.data
                ?.error ||
                err.message ||
                'Unable to load DDoS model features.'
            );
          }
        } finally {
          if (mounted) {
            setFeatureLoading(false);
          }
        }
      };

    loadFeatures();

    return () => {
      mounted = false;
    };
  }, []);

  const calculateDdosThreatScore =
    () => {
      if (!ddosResult) return null;

      const confidence = Number(
        ddosResult.confidence
      );

      if (
        !Number.isFinite(confidence)
      ) {
        return null;
      }

      return ddosResult.prediction ===
        'Attack'
        ? confidence
        : 100 - confidence;
    };

  const handleFeatureChange =
    event => {
      setFeatureValues(previous => ({
        ...previous,
        [event.target.name]:
          event.target.value
      }));
    };

  const handleFingerprintChange =
    event => {
      setFingerprintData(
        previous => ({
          ...previous,
          [event.target.name]:
            Number(
              event.target.value
            ) || 0
        })
      );
    };

  const handleBehaviorChange =
    event => {
      setBehaviorData(previous => ({
        ...previous,
        [event.target.name]:
          event.target.value
      }));
    };

  const handlePredict = async event => {
    event.preventDefault();

    setLoading(true);
    setError(null);
    setDdosResult(null);

    try {
      const invalid =
        featureNames.some(
          feature => {
            const value =
              featureValues[feature];

            return (
              value === undefined ||
              value === '' ||
              !Number.isFinite(
                Number(value)
              )
            );
          }
        );

      if (invalid) {
        throw new Error(
          'Enter a valid numeric value for every DDoS model feature.'
        );
      }

      const payload =
        Object.fromEntries(
          featureNames.map(
            feature => [
              feature,
              Number(
                featureValues[feature]
              )
            ]
          )
        );

      const response =
        await axios.post(
          API_URL + '/predict',
          payload
        );

      console.log(
        'DDoS API response:',
        response.data
      );

      const rawPrediction =
        response.data
          ?.results?.[0];

      console.log(
        'DDoS prediction result:',
        rawPrediction
      );

      if (
        response.data?.status !==
          'success' ||
        !rawPrediction ||
        ![
          'Attack',
          'Benign'
        ].includes(
          rawPrediction.classification
        ) ||
        !Number.isFinite(
          Number(
            rawPrediction.confidence
          )
        )
      ) {
        throw new Error(
          'Invalid DDoS prediction response.'
        );
      }

      const normalizedPrediction =
        {
          ...rawPrediction,
          prediction:
            rawPrediction.classification,
          classification:
            rawPrediction.classification,
          confidence: Number(
            rawPrediction.confidence
          ),
          class_code:
            rawPrediction.prediction
        };

      setDdosResult(
        normalizedPrediction
      );
    } catch (err) {
      console.error(
        'DDoS analysis error:',
        err
      );

      setError(
        err.response?.data?.error ||
          err.message ||
          'DDoS analysis failed.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handleFingerprint =
    async event => {
      event.preventDefault();

      setFingerprintLoading(true);
      setFingerprintError(null);
      setFingerprintResult(null);

      try {
        const response =
          await axios.post(
            API_URL +
              '/fingerprint',
            fingerprintData
          );

        const result =
          response.data
            ?.results?.[0];

        if (
          response.data?.status !==
            'success' ||
          !result ||
          !Number.isFinite(
            Number(
              result.anomaly_score
            )
          )
        ) {
          throw new Error(
            'Invalid fingerprint response.'
          );
        }

        setFingerprintResult(
          result
        );
      } catch (err) {
        setFingerprintError(
          err.response?.data
            ?.error ||
            err.message ||
            'Fingerprint analysis failed.'
        );
      } finally {
        setFingerprintLoading(
          false
        );
      }
    };

  const handleBehavior =
    async event => {
      event.preventDefault();

      setBehaviorLoading(true);
      setBehaviorError(null);
      setBehaviorResult(null);

      try {
        const history =
          behaviorData.flow_packets_history
            .split(',')
            .map(value =>
              Number(
                value.trim()
              )
            );

        if (
          history.length < 2 ||
          history.some(
            value =>
              !Number.isFinite(
                value
              )
          )
        ) {
          throw new Error(
            'Enter at least two valid numeric flow rates.'
          );
        }

        const response =
          await axios.post(
            API_URL +
              '/behavior',
            {
              flow_packets_history:
                history
            }
          );

        const result =
          response.data
            ?.results?.[0];

        if (
          response.data?.status !==
            'success' ||
          !result ||
          !Number.isFinite(
            Number(
              result.behavior_score
            )
          )
        ) {
          throw new Error(
            'Invalid behavioral analytics response.'
          );
        }

        setBehaviorResult(
          result
        );
      } catch (err) {
        setBehaviorError(
          err.response?.data
            ?.error ||
            err.message ||
            'Behavioral analysis failed.'
        );
      } finally {
        setBehaviorLoading(false);
      }
    };

  const handlePredictive =
    async () => {
      setPredictiveLoading(true);
      setPredictiveError(null);
      setPredictiveResult(null);

      try {
        const response =
          await axios.post(
            API_URL +
              '/predictive',
            {
              flow_history:
                demoPredictiveHistory
            }
          );

        const result =
          response.data
            ?.results?.[0];

        if (
          response.data?.status !==
            'success' ||
          !result ||
          !Number.isFinite(
            Number(
              result.future_threat_probability
            )
          )
        ) {
          throw new Error(
            'Invalid predictive threat response.'
          );
        }

        setPredictiveResult(
          result
        );
      } catch (err) {
        setPredictiveError(
          err.response?.data
            ?.message ||
            err.response?.data
              ?.error ||
            err.message ||
            'Predictive analysis failed.'
        );
      } finally {
        setPredictiveLoading(
          false
        );
      }
    };

  const generateExplanation =
    async (
      unified,
      scores
    ) => {
      setExplainLoading(true);
      setExplainError(null);

      try {
        const response =
          await axios.post(
            API_URL +
              '/explain',
            {
              unified_threat_score:
                unified.unified_threat_score,

              risk_level:
                unified.risk_level,

              ddos_score:
                scores.ddos_score,

              fingerprint_score:
                scores.fingerprint_score,

              behavior_score:
                scores.behavior_score,

              prediction_score:
                scores.prediction_score
            }
          );

        const result =
          response.data
            ?.results?.[0];

        if (
          response.data?.status !==
            'success' ||
          !result
        ) {
          throw new Error(
            'Invalid Explainable AI response.'
          );
        }

        setExplanationResult(
          result
        );
      } catch (err) {
        setExplainError(
          err.response?.data
            ?.message ||
            err.response?.data
              ?.error ||
            err.message ||
            'Explanation generation failed.'
        );
      } finally {
        setExplainLoading(false);
      }
    };

  const handleUnifiedAssessment =
    async () => {
      setUnifiedLoading(true);
      setUnifiedError(null);
      setUnifiedResult(null);
      setExplanationResult(null);
      setExplainError(null);

      try {
        if (
          !ddosResult ||
          !fingerprintResult ||
          !behaviorResult ||
          !predictiveResult
        ) {
          throw new Error(
            'Run M1, M2, M3 and M4 before building the unified assessment.'
          );
        }

        const payload = {
          ddos_score:
            calculateDdosThreatScore(),

          fingerprint_score:
            Number(
              fingerprintResult.anomaly_score
            ),

          behavior_score:
            Number(
              behaviorResult.behavior_score
            ),

          prediction_score:
            Number(
              predictiveResult.future_threat_probability
            )
        };

        const response =
          await axios.post(
            API_URL +
              '/unified-score',
            payload
          );

        const result =
          response.data
            ?.results?.[0];

        if (
          response.data?.status !==
            'success' ||
          !result ||
          !Number.isFinite(
            Number(
              result.unified_threat_score
            )
          ) ||
          typeof result.risk_level !==
            'string'
        ) {
          throw new Error(
            'Invalid unified scoring response.'
          );
        }

        setUnifiedResult(
          result
        );

        await generateExplanation(
          result,
          payload
        );
      } catch (err) {
        setUnifiedError(
          err.response?.data
            ?.message ||
            err.response?.data
              ?.error ||
            err.message ||
            'Unified assessment failed.'
        );
      } finally {
        setUnifiedLoading(false);
      }
    };

  const handleRegenerateExplanation =
    async () => {
      if (!unifiedResult) {
        return;
      }

      const scores = {
        ddos_score:
          calculateDdosThreatScore(),

        fingerprint_score:
          fingerprintResult
            ?.anomaly_score,

        behavior_score:
          behaviorResult
            ?.behavior_score,

        prediction_score:
          predictiveResult
            ?.future_threat_probability
      };

      await generateExplanation(
        unifiedResult,
        scores
      );
    };

  const handleAutomatedResponse =
    async () => {
      setResponseLoading(true);
      setResponseError(null);
      setResponseResult(null);

      try {
        if (!unifiedResult) {
          throw new Error(
            'Build the unified assessment before generating the automated response.'
          );
        }

        const scores = {
          ddos_score:
            calculateDdosThreatScore(),
          fingerprint_score:
            Number(
              fingerprintResult?.anomaly_score
            ),
          behavior_score:
            Number(
              behaviorResult?.behavior_score
            ),
          prediction_score:
            Number(
              predictiveResult?.future_threat_probability
            )
        };

        if (
          !Object.values(scores).every(
            value => Number.isFinite(value)
          )
        ) {
          throw new Error(
            'M1–M4 scores are required before generating the response recommendation.'
          );
        }

        const response =
          await axios.post(
            API_URL + '/response',
            {
              unified_threat_score:
                Number(
                  unifiedResult.unified_threat_score
                ),
              risk_level:
                unifiedResult.risk_level,
              ...scores,
              dominant_module:
                unifiedResult.dominant_risk_module ||
                '',
              explanation_summary:
                explanationResult?.summary ||
                'Response recommendation generated from the unified threat assessment.'
            }
          );

        const result =
          response.data?.results?.[0] ||
          response.data;

        if (
          response.data?.status !== 'success' ||
          !result ||
          !result.recommended_action
        ) {
          console.error(
            'M7 response received:',
            response.data
          );

          throw new Error(
            'Invalid automated response result.'
          );
        }

        setResponseResult(result);
      } catch (err) {
        setResponseError(
          err.response?.data?.message ||
            err.response?.data?.error ||
            err.message ||
            'Automated response analysis failed.'
        );
      } finally {
        setResponseLoading(false);
      }
    };

  const moduleStatuses = {
    1: moduleHealth.ddos,
    2: moduleHealth.fingerprint,
    3: moduleHealth.behavior,
    4: moduleHealth.predictive,
    5: moduleHealth.unified,
    6: moduleHealth.explainable,
    7: moduleHealth.response
  };

  const readyCount =
    Object.values(
      moduleStatuses
    ).filter(
      status => status === 'ready'
    ).length;

  const riskLevel =
    unifiedResult?.risk_level ||
    null;

  const threatState =
    riskLevel
      ? riskLevel.toUpperCase()
      : ddosResult?.prediction ===
          'Attack'
        ? 'HIGH RISK'
        : behaviorResult?.classification ===
            'High Risk'
          ? 'SUSPICIOUS'
          : 'MONITORING';

  const threatClass =
    riskLevel === 'Critical' ||
    riskLevel === 'High' ||
    ddosResult?.prediction ===
      'Attack'
      ? 'danger'
      : riskLevel === 'Medium' ||
          behaviorResult?.classification ===
            'Suspicious'
        ? 'warning'
        : 'neutral';

  const scrollTo = id => {
    setMobileMenu(false);

    if (id === 'overview') {
      setActiveView(
        'overview'
      );
    } else {
      setActiveView(
        'analysis'
      );
    }

    document
      .getElementById(id)
      ?.scrollIntoView({
        behavior: 'smooth',
        block: 'start'
      });
  };

  return (
    <div className="soc-app">
      <div className="background-grid" />

      <aside
        className={
          'sidebar' +
          (mobileMenu
            ? ' open'
            : '')
        }
      >
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck
              size={23}
            />
          </div>

          <div>
            <strong>
              Sentinel AI
            </strong>

            <span>
              Threat Intelligence
            </span>
          </div>

          <button
            className="mobile-close"
            onClick={() =>
              setMobileMenu(
                false
              )
            }
          >
            <X size={20} />
          </button>
        </div>

        <div className="sidebar-section-label">
          MONITORING
        </div>

        <nav className="sidebar-nav">
          <button
            className={
              activeView ===
              'overview'
                ? 'active'
                : ''
            }
            onClick={() =>
              scrollTo(
                'overview'
              )
            }
          >
            <LayoutDashboard
              size={18}
            />

            <span>
              Overview
            </span>
          </button>

          <button
            className={
              activeView ===
              'analysis'
                ? 'active'
                : ''
            }
            onClick={() =>
              scrollTo(
                'analysis'
              )
            }
          >
            <Radar size={18} />

            <span>
              Threat Analysis
            </span>
          </button>
        </nav>

        <div className="sidebar-section-label">
          SECURITY MODULES
        </div>

        <nav className="sidebar-nav module-nav">
          {modules.map(
            module => {
              const Icon =
                module.icon;

              const status =
                moduleStatuses[
                  module.id
                ];

              return (
                <button
                  key={
                    module.id
                  }
                  onClick={() =>
                    scrollTo(
                      'module-' +
                        module.id
                    )
                  }
                >
                  <Icon
                    size={17}
                  />

                  <span>
                    M
                    {module.id}
                    {' · '}
                    {
                      module.name
                    }
                  </span>

                  <span
                    className={
                      'nav-status ' +
                      (status ===
                      'ready'
                        ? 'ready'
                        : 'planned')
                    }
                  />
                </button>
              );
            }
          )}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-system">
            <div className="system-pulse">
              <span />
            </div>

            <div>
              <strong>
                Backend API
              </strong>

              <span>
                localhost:5000
              </span>
            </div>
          </div>

          <button className="settings-button">
            <Settings
              size={17}
            />

            Settings
          </button>
        </div>
      </aside>

      {mobileMenu && (
        <button
          className="mobile-overlay"
          onClick={() =>
            setMobileMenu(
              false
            )
          }
        />
      )}

      <main className="main-content">
        <header className="topbar">
          <button
            className="mobile-menu-button"
            onClick={() =>
              setMobileMenu(
                true
              )
            }
          >
            <Menu size={21} />
          </button>

          <div className="breadcrumb">
            <span>
              Security Center
            </span>

            <ChevronRight
              size={15}
            />

            <strong>
              {activeView ===
              'overview'
                ? 'Overview'
                : 'Analysis'}
            </strong>
          </div>

          <div className="topbar-actions">
            <StatusBadge
              status={
                moduleHealth.api ===
                'connected'
                  ? 'ready'
                  : 'planned'
              }
            >
              {moduleHealth.api ===
              'connected'
                ? 'Backend Reachable'
                : 'API Unavailable'}
            </StatusBadge>

            <div className="server-indicator">
              <Server size={16} />

              <span>
                {moduleHealth.api ===
                'connected'
                  ? 'API Connected'
                  : 'API Offline'}
              </span>
            </div>
          </div>
        </header>

        <div className="page">
          <section
            id="overview"
            className="hero-section"
          >
            <div>
              <div className="eyebrow">
                <Activity size={14} />

                AI-POWERED SECURITY
                OPERATIONS
              </div>

              <h1>
                Security Overview
              </h1>

              <p>
                Multi-layer network
                threat analysis
                combining detection,
                traffic fingerprinting,
                behavior, prediction,
                unified scoring,
                explainable AI and
                controlled response.
              </p>
            </div>

            <div
              className={
                'overall-state ' +
                threatClass
              }
            >
              <span className="state-label">
                CURRENT SECURITY
                STATE
              </span>

              <strong>
                {threatState}
              </strong>

              <small>
                {unifiedResult
                  ? 'Based on unified M1–M5 assessment'
                  : 'Based on available module results'}
              </small>
            </div>
          </section>

          <section className="metrics-grid">
            <MetricCard
              icon={Gauge}
              label="Unified Threat Score"
              value={
                unifiedResult
                  ? unifiedResult.unified_threat_score
                  : '--'
              }
              subtext={
                unifiedResult
                  ? unifiedResult.risk_level +
                    ' risk'
                  : 'Run M1–M4 assessment'
              }
              accent="red"
            />

            <MetricCard
              icon={ShieldAlert}
              label="DDoS Detection"
              value={
                ddosResult
                  ? ddosResult.prediction
                  : '--'
              }
              subtext={
                ddosResult
                  ? ddosResult.confidence +
                    '% confidence'
                  : 'Awaiting analysis'
              }
              accent={
                ddosResult?.prediction ===
                'Attack'
                  ? 'red'
                  : 'cyan'
              }
            />

            <MetricCard
              icon={Network}
              label="Active Modules"
              value={
                readyCount +
                '/7'
              }
              subtext="Modules reporting ready"
              accent="purple"
            />

            <MetricCard
              icon={CircleCheck}
              label="System Status"
              value={
                moduleHealth.api ===
                'connected'
                  ? 'ONLINE'
                  : 'OFFLINE'
              }
              subtext={
                moduleHealth.api ===
                'connected'
                  ? 'Flask API reachable'
                  : 'Backend unavailable'
              }
              accent="green"
            />
          </section>

          <section
            id="analysis"
            className="content-section"
          >
            <div className="section-heading">
              <div>
                <span className="section-kicker">
                  SECURITY PIPELINE
                </span>

                <h2>
                  Threat Analysis
                </h2>

                <p>
                  Current status
                  across the seven
                  security modules.
                </p>
              </div>

              <StatusBadge>
                {readyCount} ready
              </StatusBadge>
            </div>

            <div className="pipeline-card">
              {modules.map(
                (module, index) => {
                  const Icon =
                    module.icon;

                  const status =
                    moduleStatuses[
                      module.id
                    ];

                  return (
                    <React.Fragment
                      key={
                        module.id
                      }
                    >
                      <div className="module-status-row">
                        <div
                          className={
                            'module-icon ' +
                            module.accent
                          }
                        >
                          <Icon
                            size={17}
                          />
                        </div>

                        <div className="module-status-copy">
                          <span>
                            Module{' '}
                            {
                              module.id
                            }
                          </span>

                          <strong>
                            {
                              module.name
                            }
                          </strong>
                        </div>

                        <StatusBadge
                          status={
                            status ===
                            'ready'
                              ? 'ready'
                              : 'planned'
                          }
                        >
                          {status ===
                          'ready'
                            ? 'READY'
                            : status ===
                                'unavailable'
                              ? 'UNAVAILABLE'
                              : 'PLANNED'}
                        </StatusBadge>
                      </div>

                      {index <
                        modules.length -
                          1 && (
                        <div className="pipeline-connector">
                          <ChevronRight
                            size={14}
                          />
                        </div>
                      )}
                    </React.Fragment>
                  );
                }
              )}
            </div>
          </section>

          <section className="analysis-grid">
            <div className="analysis-panel">
              <div className="panel-heading">
                <div>
                  <span className="section-kicker">
                    CURRENT EVIDENCE
                  </span>

                  <h3>
                    Security Signals
                  </h3>
                </div>

                <Activity
                  size={19}
                />
              </div>

              <div className="signal-list">
                <div className="signal-row">
                  <div className="signal-icon cyan">
                    <ShieldAlert
                      size={16}
                    />
                  </div>

                  <div>
                    <strong>
                      DDoS Detection
                    </strong>

                    <span>
                      {ddosResult
                        ? ddosResult.prediction
                        : 'Awaiting analysis'}
                    </span>
                  </div>

                  <b>
                    {ddosResult
                      ? calculateDdosThreatScore()?.toFixed(
                          1
                        )
                      : '--'}
                  </b>
                </div>

                <div className="signal-row">
                  <div className="signal-icon purple">
                    <Fingerprint
                      size={16}
                    />
                  </div>

                  <div>
                    <strong>
                      Fingerprinting
                    </strong>

                    <span>
                      {fingerprintResult
                        ? fingerprintResult.classification
                        : 'Awaiting analysis'}
                    </span>
                  </div>

                  <b>
                    {fingerprintResult
                      ? fingerprintResult.anomaly_score
                      : '--'}
                  </b>
                </div>

                <div className="signal-row">
                  <div className="signal-icon amber">
                    <Brain size={16} />
                  </div>

                  <div>
                    <strong>
                      Behavioral Analytics
                    </strong>

                    <span>
                      {behaviorResult
                        ? behaviorResult.classification
                        : 'Awaiting analysis'}
                    </span>
                  </div>

                  <b>
                    {behaviorResult
                      ? behaviorResult.behavior_score
                      : '--'}
                  </b>
                </div>

                <div className="signal-row">
                  <div className="signal-icon blue">
                    <Radar size={16} />
                  </div>

                  <div>
                    <strong>
                      Predictive Detection
                    </strong>

                    <span>
                      {predictiveResult
                        ? predictiveResult.classification
                        : 'Awaiting analysis'}
                    </span>
                  </div>

                  <b>
                    {predictiveResult
                      ? predictiveResult.future_threat_probability +
                        '%'
                      : '--'}
                  </b>
                </div>
              </div>
            </div>

            <div className="analysis-panel">
              <div className="panel-heading">
                <div>
                  <span className="section-kicker">
                    UNIFIED ASSESSMENT
                  </span>

                  <h3>
                    Current State
                  </h3>
                </div>

                {threatClass ===
                'danger' ? (
                  <ShieldAlert
                    size={21}
                  />
                ) : (
                  <ShieldCheck
                    size={21}
                  />
                )}
              </div>

              <div
                className={
                  'assessment ' +
                  threatClass
                }
              >
                <div className="assessment-ring">
                  <span>
                    {unifiedResult
                      ? unifiedResult.unified_threat_score
                      : '--'}
                  </span>
                </div>

                <div>
                  <strong>
                    {threatState}
                  </strong>

                  <p>
                    {unifiedResult
                      ? 'Dominant module: ' +
                        unifiedResult.dominant_risk_module
                      : 'Run M1–M4, then build the unified assessment.'}
                  </p>
                </div>
              </div>

              <div className="assessment-note">
                <AlertTriangle
                  size={15}
                />

                <span>
                  M5 combines DDoS,
                  fingerprint,
                  behavioral and
                  predictive scores
                  into one 0–100
                  risk assessment. M7 then
                  recommends a controlled
                  response.
                </span>
              </div>
            </div>
          </section>

          <section
            id="module-1"
            className="module-section"
          >
            <ModuleHeader
              number="01"
              accent="cyan"
              kicker="CORE DETECTION"
              title="DDoS Detection"
              description="Analyze five network-flow features using the trained Random Forest model."
              status={
                moduleHealth.ddos
              }
            />

            <div className="module-layout">
              <form
                className="form-panel"
                onSubmit={
                  handlePredict
                }
              >
                <PanelTitle
                  title="Network-Flow Inputs"
                  sub="Five features used by Module 1"
                  icon={
                    <Network
                      size={19}
                    />
                  }
                />

                {featureLoading && (
                  <div className="feature-loading">
                    <RefreshCw
                      className="spin"
                      size={17}
                    />

                    Loading model
                    features...
                  </div>
                )}

                {featureError && (
                  <div className="error-box">
                    {featureError}
                  </div>
                )}

                {!featureLoading &&
                  !featureError && (
                    <div className="input-grid">
                      {featureNames.map(
                        feature => (
                          <label
                            className="field"
                            key={
                              feature
                            }
                          >
                            <span>
                              {
                                feature
                              }
                            </span>

                            <input
                              type="number"
                              step="any"
                              name={
                                feature
                              }
                              value={
                                featureValues[
                                  feature
                                ] ||
                                ''
                              }
                              onChange={
                                handleFeatureChange
                              }
                              placeholder="Numeric value"
                            />
                          </label>
                        )
                      )}
                    </div>
                  )}

                {error && (
                  <div className="error-box">
                    {error}
                  </div>
                )}

                <button
                  type="submit"
                  className="primary-button cyan-button"
                  disabled={
                    loading ||
                    featureLoading ||
                    Boolean(
                      featureError
                    )
                  }
                >
                  {loading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <ShieldAlert
                      size={18}
                    />
                  )}

                  {loading
                    ? 'Analyzing...'
                    : 'Run DDoS Analysis'}
                </button>
              </form>

              <ResultPanel
                title="Detection Result"
                sub="Latest Module 1 response"
              >
                {ddosResult ? (
                  <ResultState
                    type={
                      ddosResult.prediction ===
                      'Attack'
                        ? 'danger'
                        : 'safe'
                    }
                    icon={
                      ddosResult.prediction ===
                      'Attack' ? (
                        <ShieldAlert
                          size={36}
                        />
                      ) : (
                        <ShieldCheck
                          size={36}
                        />
                      )
                    }
                    label="Prediction"
                    value={
                      ddosResult.prediction
                    }
                    sub={
                      'Confidence ' +
                      ddosResult.confidence +
                      '%'
                    }
                  />
                ) : (
                  <EmptyState
                    icon={
                      <CircleDot
                        size={28}
                      />
                    }
                    title="Awaiting analysis"
                    text="Submit a network-flow record to see the DDoS result."
                  />
                )}

                {ddosResult && (
                  <div className="prediction-details">
                    <div className="prediction-detail">
                      <span>
                        Threat Score
                      </span>

                      <strong>
                        {calculateDdosThreatScore()?.toFixed(
                          2
                        )}
                      </strong>
                    </div>

                    <div className="prediction-detail">
                      <span>
                        Confidence
                      </span>

                      <strong>
                        {
                          ddosResult.confidence
                        }
                        %
                      </strong>
                    </div>

                    <div className="prediction-detail">
                      <span>
                        Class Code
                      </span>

                      <strong>
                        {
                          ddosResult.class_code
                        }
                      </strong>
                    </div>
                  </div>
                )}
              </ResultPanel>
            </div>
          </section>

          <section
            id="module-2"
            className="module-section"
          >
            <ModuleHeader
              number="02"
              accent="purple"
              kicker="TRAFFIC FINGERPRINT"
              title="Device / Traffic Fingerprinting"
              description="Compare observed traffic characteristics against the benign baseline."
              status={
                moduleHealth.fingerprint
              }
            />

            <div className="module-layout">
              <form
                className="form-panel"
                onSubmit={
                  handleFingerprint
                }
              >
                <PanelTitle
                  title="Fingerprint Features"
                  sub="Current anomaly threshold: 38"
                  icon={
                    <Fingerprint
                      size={19}
                    />
                  }
                />

                <div className="input-grid">
                  {Object.keys(
                    fingerprintData
                  ).map(
                    feature => (
                      <label
                        className="field"
                        key={
                          feature
                        }
                      >
                        <span>
                          {feature}
                        </span>

                        <input
                          type="number"
                          step="any"
                          name={
                            feature
                          }
                          value={
                            fingerprintData[
                              feature
                            ]
                          }
                          onChange={
                            handleFingerprintChange
                          }
                        />
                      </label>
                    )
                  )}
                </div>

                {fingerprintError && (
                  <div className="error-box">
                    {
                      fingerprintError
                    }
                  </div>
                )}

                <button
                  type="submit"
                  className="primary-button purple-button"
                  disabled={
                    fingerprintLoading
                  }
                >
                  {fingerprintLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Fingerprint
                      size={18}
                    />
                  )}

                  {fingerprintLoading
                    ? 'Analyzing...'
                    : 'Run Fingerprint Analysis'}
                </button>
              </form>

              <ResultPanel
                title="Fingerprint Result"
                sub="Deviation from benign baseline"
              >
                {fingerprintResult ? (
                  <ResultState
                    type={
                      fingerprintResult.classification ===
                      'Anomalous'
                        ? 'danger'
                        : 'safe'
                    }
                    icon={
                      fingerprintResult.classification ===
                      'Anomalous' ? (
                        <ShieldAlert
                          size={36}
                        />
                      ) : (
                        <ShieldCheck
                          size={36}
                        />
                      )
                    }
                    label="Classification"
                    value={
                      fingerprintResult.classification
                    }
                    sub={
                      'Anomaly score ' +
                      fingerprintResult.anomaly_score
                    }
                  />
                ) : (
                  <EmptyState
                    icon={
                      <Fingerprint
                        size={28}
                      />
                    }
                    title="Awaiting analysis"
                    text="Fingerprint analysis results will appear here."
                  />
                )}
              </ResultPanel>
            </div>

            {fingerprintResult && (
              <div className="detail-card">
                <div className="detail-card-heading">
                  <h3>
                    Feature Deviations
                  </h3>

                  <span>
                    Returned by Module 2
                  </span>
                </div>

                <div className="deviation-grid">
                  {Object.entries(
                    fingerprintResult.feature_deviations ||
                      {}
                  ).map(
                    ([feature, value]) => (
                      <div
                        className="deviation-item"
                        key={
                          feature
                        }
                      >
                        <span>
                          {feature}
                        </span>

                        <strong>
                          {value}
                        </strong>
                      </div>
                    )
                  )}
                </div>
              </div>
            )}
          </section>

          <section
            id="module-3"
            className="module-section"
          >
            <ModuleHeader
              number="03"
              accent="amber"
              kicker="TEMPORAL ANALYSIS"
              title="Behavioral Analytics"
              description="Analyze traffic trends, bursts, persistence and escalation."
              status={
                moduleHealth.behavior
              }
            />

            <div className="module-layout">
              <form
                className="form-panel"
                onSubmit={
                  handleBehavior
                }
              >
                <PanelTitle
                  title="Traffic History"
                  sub="Chronological Flow Packets/s values"
                  icon={
                    <Brain
                      size={19}
                    />
                  }
                />

                <label className="field">
                  <span>
                    Flow Packets/s
                    History
                  </span>

                  <input
                    type="text"
                    name="flow_packets_history"
                    value={
                      behaviorData.flow_packets_history
                    }
                    onChange={
                      handleBehaviorChange
                    }
                    placeholder="150,160,170,180,190"
                  />

                  <small>
                    Example:
                    150,160,170,180,190
                  </small>
                </label>

                {behaviorError && (
                  <div className="error-box">
                    {behaviorError}
                  </div>
                )}

                <button
                  type="submit"
                  className="primary-button amber-button"
                  disabled={
                    behaviorLoading
                  }
                >
                  {behaviorLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Brain
                      size={18}
                    />
                  )}

                  {behaviorLoading
                    ? 'Analyzing...'
                    : 'Run Behavioral Analysis'}
                </button>
              </form>

              <ResultPanel
                title="Behavior Result"
                sub="Latest Module 3 response"
              >
                {behaviorResult ? (
                  <ResultState
                    type={
                      behaviorResult.classification ===
                      'High Risk'
                        ? 'danger'
                        : behaviorResult.classification ===
                            'Suspicious'
                          ? 'warning'
                          : 'safe'
                    }
                    icon={
                      behaviorResult.classification ===
                      'Normal' ? (
                        <ShieldCheck
                          size={36}
                        />
                      ) : (
                        <ShieldAlert
                          size={36}
                        />
                      )
                    }
                    label="Classification"
                    value={
                      behaviorResult.classification
                    }
                    sub={
                      'Behavior score ' +
                      behaviorResult.behavior_score
                    }
                  />
                ) : (
                  <EmptyState
                    icon={
                      <Brain
                        size={28}
                      />
                    }
                    title="Awaiting analysis"
                    text="Submit a traffic history to analyze behavior."
                  />
                )}
              </ResultPanel>
            </div>

            {behaviorResult && (
              <div className="detail-card">
                <div className="detail-card-heading">
                  <h3>
                    Behavior Signals
                  </h3>

                  <span>
                    Module 3 indicators
                  </span>
                </div>

                <div className="behavior-metrics">
                  <div className="behavior-metric">
                    <span>
                      Trend
                    </span>

                    <strong>
                      {
                        behaviorResult.trend
                      }
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Burst
                    </span>

                    <strong>
                      {behaviorResult.burst_detected
                        ? 'Yes'
                        : 'No'}
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Persistence
                    </span>

                    <strong>
                      {
                        behaviorResult.persistence
                      }
                      %
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Escalation
                    </span>

                    <strong>
                      {
                        behaviorResult.escalation
                      }
                      %
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Average
                    </span>

                    <strong>
                      {
                        behaviorResult.average_flow_packets
                      }
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Maximum
                    </span>

                    <strong>
                      {
                        behaviorResult.maximum_flow_packets
                      }
                    </strong>
                  </div>
                </div>
              </div>
            )}
          </section>

          <section
            id="module-4"
            className="module-section"
          >
            <ModuleHeader
              number="04"
              accent="blue"
              kicker="TEMPORAL PREDICTION"
              title="Predictive Threat Detection"
              description="Use the trained GRU to estimate near-future threat probability."
              status={
                moduleHealth.predictive
              }
            />

            <div className="module-layout">
              <div className="form-panel">
                <PanelTitle
                  title="GRU Prediction"
                  sub="10 flows × 18 features"
                  icon={
                    <Radar
                      size={19}
                    />
                  }
                />

                <p className="feature-form-intro">
                  The dashboard sends a
                  model-compatible
                  demonstration
                  sequence to the
                  trained GRU. This
                  is not live packet
                  capture.
                </p>

                <div className="prediction-details">
                  <ScorePreview
                    label="Sequence"
                    value={10}
                  />

                  <ScorePreview
                    label="Features"
                    value={18}
                  />

                  <ScorePreview
                    label="Horizon"
                    value={3}
                  />

                  <ScorePreview
                    label="Threshold"
                    value={0.5}
                  />
                </div>

                {predictiveError && (
                  <div className="error-box">
                    {
                      predictiveError
                    }
                  </div>
                )}

                <button
                  type="button"
                  className="primary-button blue-button"
                  onClick={
                    handlePredictive
                  }
                  disabled={
                    predictiveLoading ||
                    moduleHealth.predictive !==
                      'ready'
                  }
                >
                  {predictiveLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Radar
                      size={18}
                    />
                  )}

                  {predictiveLoading
                    ? 'Running GRU...'
                    : 'Run Predictive Analysis'}
                </button>
              </div>

              <ResultPanel
                title="Prediction Result"
                sub="Near-future threat probability"
              >
                {predictiveResult ? (
                  <ResultState
                    type={
                      predictiveResult.prediction ===
                      1
                        ? 'danger'
                        : 'safe'
                    }
                    icon={
                      predictiveResult.prediction ===
                      1 ? (
                        <ShieldAlert
                          size={36}
                        />
                      ) : (
                        <ShieldCheck
                          size={36}
                        />
                      )
                    }
                    label="Prediction"
                    value={
                      predictiveResult.classification
                    }
                    sub={
                      predictiveResult.future_threat_probability +
                      '% probability'
                    }
                  />
                ) : (
                  <EmptyState
                    icon={
                      <Radar
                        size={28}
                      />
                    }
                    title="Awaiting prediction"
                    text="Run the GRU sequence to obtain a future-threat probability."
                  />
                )}

                {predictiveResult && (
                  <div className="prediction-details">
                    <div className="prediction-detail">
                      <span>
                        Probability
                      </span>

                      <strong>
                        {
                          predictiveResult.future_threat_probability
                        }
                        %
                      </strong>
                    </div>

                    <div className="prediction-detail">
                      <span>
                        Horizon
                      </span>

                      <strong>
                        Next{' '}
                        {
                          predictiveResult.prediction_horizon_flows
                        }{' '}
                        flows
                      </strong>
                    </div>

                    <div className="prediction-detail">
                      <span>
                        Model
                      </span>

                      <strong>
                        {
                          predictiveResult.model_version
                        }
                      </strong>
                    </div>
                  </div>
                )}
              </ResultPanel>
            </div>
          </section>

          <section
            id="module-5"
            className="module-section"
          >
            <ModuleHeader
              number="05"
              accent="red"
              kicker="RISK FUSION"
              title="Unified Threat Scoring"
              description="Combine M1–M4 evidence into one normalized 0–100 threat score."
              status={
                moduleHealth.unified
              }
            />

            <div className="module-layout">
              <div className="form-panel">
                <PanelTitle
                  title="Input Scores"
                  sub="Values supplied to M5"
                  icon={
                    <Gauge
                      size={19}
                    />
                  }
                />

                <div className="prediction-details">
                  <ScorePreview
                    label="DDoS"
                    value={
                      calculateDdosThreatScore()
                    }
                  />

                  <ScorePreview
                    label="Fingerprint"
                    value={
                      fingerprintResult?.anomaly_score
                    }
                  />

                  <ScorePreview
                    label="Behavior"
                    value={
                      behaviorResult?.behavior_score
                    }
                  />

                  <ScorePreview
                    label="Prediction"
                    value={
                      predictiveResult?.future_threat_probability
                    }
                  />
                </div>

                {unifiedError && (
                  <div className="error-box">
                    {unifiedError}
                  </div>
                )}

                <button
                  type="button"
                  className="primary-button red-button"
                  onClick={
                    handleUnifiedAssessment
                  }
                  disabled={
                    unifiedLoading ||
                    explainLoading ||
                    moduleHealth.unified !==
                      'ready'
                  }
                >
                  {unifiedLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Gauge
                      size={18}
                    />
                  )}

                  {unifiedLoading
                    ? 'Calculating...'
                    : 'Build Unified Assessment'}
                </button>

                <small className="form-footnote">
                  Requires successful
                  M1, M2, M3 and M4
                  results.
                </small>
              </div>

              <ResultPanel
                title="Unified Result"
                sub="Weighted threat assessment"
              >
                {unifiedResult ? (
                  <>
                    <ResultState
                      type={
                        unifiedResult.risk_level ===
                          'Critical' ||
                        unifiedResult.risk_level ===
                          'High'
                          ? 'danger'
                          : unifiedResult.risk_level ===
                              'Medium'
                            ? 'warning'
                            : 'safe'
                      }
                      icon={
                        unifiedResult.risk_level ===
                          'Critical' ||
                        unifiedResult.risk_level ===
                          'High' ? (
                          <ShieldAlert
                            size={36}
                          />
                        ) : (
                          <ShieldCheck
                            size={36}
                          />
                        )
                      }
                      label="Unified Threat Score"
                      value={
                        unifiedResult.unified_threat_score
                      }
                      sub={
                        unifiedResult.risk_level +
                        ' Risk'
                      }
                    />

                    <div className="prediction-details">
                      <div className="prediction-detail">
                        <span>
                          Dominant Module
                        </span>

                        <strong>
                          {
                            unifiedResult.dominant_risk_module
                          }
                        </strong>
                      </div>
                    </div>
                  </>
                ) : (
                  <EmptyState
                    icon={
                      <Gauge
                        size={28}
                      />
                    }
                    title="Assessment not built"
                    text="Run M1–M4, then build the unified assessment."
                  />
                )}
              </ResultPanel>
            </div>

            {unifiedResult?.risk_factors && (
              <div className="detail-card">
                <div className="detail-card-heading">
                  <h3>
                    Risk Factors
                  </h3>

                  <span>
                    Indicators identified
                    by M5
                  </span>
                </div>

                <div className="behavior-metrics">
                  {unifiedResult.risk_factors.map(
                    factor => (
                      <div
                        className="behavior-metric"
                        key={
                          factor
                        }
                      >
                        <span>
                          Indicator
                        </span>

                        <strong>
                          {factor}
                        </strong>
                      </div>
                    )
                  )}
                </div>
              </div>
            )}
          </section>

          <section
            id="module-6"
            className="module-section"
          >
            <ModuleHeader
              number="06"
              accent="violet"
              kicker="EXPLAINABLE SECURITY"
              title="Explainable AI"
              description="Translate the unified threat score into human-readable security reasons."
              status={
                moduleHealth.explainable
              }
            />

            <div className="module-layout">
              <div className="form-panel">
                <PanelTitle
                  title="Explanation Engine"
                  sub="Model-agnostic rule-based interpretation"
                  icon={
                    <Sparkles
                      size={19}
                    />
                  }
                />

                <p className="feature-form-intro">
                  M6 explains the
                  upstream scores from
                  M1–M5. It is
                  intentionally described
                  as rule-based
                  interpretation rather
                  than SHAP or LIME.
                </p>

                <div className="prediction-details">
                  <div className="prediction-detail">
                    <span>
                      Type
                    </span>

                    <strong>
                      Rule-Based
                    </strong>
                  </div>

                  <div className="prediction-detail">
                    <span>
                      Upstream
                    </span>

                    <strong>
                      M1–M5
                    </strong>
                  </div>

                  <div className="prediction-detail">
                    <span>
                      Status
                    </span>

                    <strong>
                      {explanationResult
                        ? 'Generated'
                        : 'Awaiting M5'}
                    </strong>
                  </div>
                </div>

                {explainError && (
                  <div className="error-box">
                    {explainError}
                  </div>
                )}

                <button
                  type="button"
                  className="primary-button violet-button"
                  onClick={
                    handleRegenerateExplanation
                  }
                  disabled={
                    !unifiedResult ||
                    explainLoading ||
                    unifiedLoading ||
                    moduleHealth.explainable !==
                      'ready'
                  }
                >
                  {explainLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Sparkles
                      size={18}
                    />
                  )}

                  {explainLoading
                    ? 'Generating...'
                    : 'Generate Explanation'}
                </button>
              </div>

              <ResultPanel
                title="AI Explanation"
                sub="Why this risk was assigned"
              >
                {explanationResult ? (
                  <>
                    <div className="explanation-summary">
                      <Sparkles
                        size={21}
                      />

                      <p>
                        {
                          explanationResult.summary
                        }
                      </p>
                    </div>

                    <div className="explanation-list">
                      {explanationResult.explanations?.map(
                        item => (
                          <div
                            className="explanation-item"
                            key={
                              item.module +
                              '-' +
                              item.score
                            }
                          >
                            <div className="explanation-item-top">
                              <strong>
                                {
                                  item.module
                                }
                              </strong>

                              <span>
                                {
                                  item.severity
                                }
                              </span>
                            </div>

                            <small>
                              Score{' '}
                              {
                                item.score
                              }
                            </small>

                            <p>
                              {
                                item.reason
                              }
                            </p>
                          </div>
                        )
                      )}
                    </div>
                  </>
                ) : (
                  <EmptyState
                    icon={
                      <Sparkles
                        size={28}
                      />
                    }
                    title="Awaiting explanation"
                    text="Build the unified assessment first, then M6 will explain the strongest indicators."
                  />
                )}
              </ResultPanel>
            </div>
          </section>

          <section
            id="module-7"
            className="module-section"
          >
            <ModuleHeader
              number="07"
              accent="green"
              kicker="RESPONSE AUTOMATION"
              title="Automated Response"
              description="Evaluate the unified threat assessment and recommend a controlled security response."
              status={moduleHealth.response}
            />

            <div className="module-layout">
              <div className="form-panel">
                <PanelTitle
                  title="Response Decision"
                  sub="Controlled, recommendation-only action layer"
                  icon={
                    <Zap
                      size={19}
                    />
                  }
                />

                <p className="feature-form-intro">
                  M7 uses the M5 unified threat score and M6 security explanation to recommend a controlled response. No firewall rule, IP block or network action is executed by this module.
                </p>

                <div className="prediction-details">
                  <ScorePreview
                    label="Unified Score"
                    value={
                      unifiedResult?.unified_threat_score
                    }
                  />

                  <div className="prediction-detail">
                    <span>
                      Risk Level
                    </span>
                    <strong>
                      {unifiedResult?.risk_level || '--'}
                    </strong>
                  </div>

                  <div className="prediction-detail">
                    <span>
                      M6 Explanation
                    </span>
                    <strong>
                      {explanationResult
                        ? 'Available'
                        : 'Awaiting M6'}
                    </strong>
                  </div>
                </div>

                {responseError && (
                  <div className="error-box">
                    {responseError}
                  </div>
                )}

                <button
                  type="button"
                  className="primary-button"
                  onClick={
                    handleAutomatedResponse
                  }
                  disabled={
                    responseLoading ||
                    !unifiedResult ||
                    moduleHealth.response !== 'ready'
                  }
                >
                  {responseLoading ? (
                    <RefreshCw
                      className="spin"
                      size={18}
                    />
                  ) : (
                    <Zap
                      size={18}
                    />
                  )}

                  {responseLoading
                    ? 'Evaluating...'
                    : 'Generate Response Recommendation'}
                </button>

                <small className="form-footnote">
                  Requires a successful M5 unified assessment. M6 explanation is included when available.
                </small>
              </div>

              <ResultPanel
                title="Response Decision"
                sub="Latest Module 7 recommendation"
              >
                {responseResult ? (
                  <>
                    <ResultState
                      type={
                        responseResult.priority === 'Critical'
                          ? 'danger'
                          : responseResult.priority === 'High'
                            ? 'warning'
                            : 'safe'
                      }
                      icon={
                        responseResult.recommended_action === 'Monitor' ? (
                          <ShieldCheck
                            size={36}
                          />
                        ) : (
                          <Zap
                            size={36}
                          />
                        )
                      }
                      label="Recommended Action"
                      value={
                        responseResult.recommended_action
                      }
                      sub={
                        responseResult.priority +
                        ' Priority'
                      }
                    />

                    <div className="prediction-details">
                      <div className="prediction-detail">
                        <span>
                          Safety Level
                        </span>
                        <strong>
                          {responseResult.safety_level}
                        </strong>
                      </div>

                      <div className="prediction-detail">
                        <span>
                          Escalation
                        </span>
                        <strong>
                          {responseResult.escalation_required
                            ? 'Required'
                            : 'Not required'}
                        </strong>
                      </div>

                      <div className="prediction-detail">
                        <span>
                          Execution
                        </span>
                        <strong>
                          Recommendation only
                        </strong>
                      </div>
                    </div>
                  </>
                ) : (
                  <EmptyState
                    icon={
                      <Zap
                        size={28}
                      />
                    }
                    title="Awaiting response decision"
                    text="Build the M5 unified assessment, then generate the controlled M7 recommendation."
                  />
                )}
              </ResultPanel>
            </div>

            {responseResult && (
              <div className="detail-card">
                <div className="detail-card-heading">
                  <h3>
                    Response Evidence
                  </h3>
                  <span>
                    Controlled security action details
                  </span>
                </div>

                <div className="behavior-metrics">
                  <div className="behavior-metric">
                    <span>
                      Action Description
                    </span>
                    <strong>
                      {responseResult.action_description}
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Dominant Module
                    </span>
                    <strong>
                      {responseResult.dominant_module || '--'}
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Automatic Execution
                    </span>
                    <strong>
                      {responseResult.automatic_execution ? 'Enabled' : 'Disabled'}
                    </strong>
                  </div>

                  <div className="behavior-metric">
                    <span>
                      Execution Mode
                    </span>
                    <strong>
                      {responseResult.execution_mode}
                    </strong>
                  </div>
                </div>

                {responseResult.escalation_reasons?.length > 0 && (
                  <div className="explanation-list">
                    {responseResult.escalation_reasons.map(
                      reason => (
                        <div
                          className="explanation-item"
                          key={reason}
                        >
                          <div className="explanation-item-top">
                            <strong>
                              Escalation Reason
                            </strong>
                            <span>
                              Critical
                            </span>
                          </div>
                          <p>
                            {reason}
                          </p>
                        </div>
                      )
                    )}
                  </div>
                )}

                <div className="assessment-note">
                  <AlertTriangle
                    size={15}
                  />
                  <span>
                    Recommendation only: M7 does not perform real network blocking or other automatic containment.
                  </span>
                </div>
              </div>
            )}
          </section>

          <footer className="footer">
            <div>
              <strong>
                Sentinel AI
              </strong>

              <span>
                AI-Powered Multi-Layer
                Cybersecurity Threat
                Detection System
              </span>
            </div>

            <span>
              Mini-project prototype ·{' '}
              {readyCount}/7 modules
              ready · M7 recommendation-only
            </span>
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;