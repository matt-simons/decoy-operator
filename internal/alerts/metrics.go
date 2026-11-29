package alerts

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	alertsReceived = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "decoy_alerts_received_total",
		Help: "Alerts accepted by the receiver, by source (falco, honey).",
	}, []string{"source"})
	alertsMerged = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "decoy_alerts_merged_total",
		Help: "Alerts merged into an incident already being tracked.",
	}, []string{"source"})
	alertsDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "decoy_alerts_dropped_total",
		Help: "Alerts dropped because the queue was full.",
	}, []string{"source"})
	queueDepth = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "decoy_alert_queue_depth",
		Help: "New incidents waiting to be traced.",
	})
	traceErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "decoy_alert_trace_errors_total",
		Help: "Incidents whose attribution failed (they are still recorded).",
	})
	statusWrites = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "decoy_incident_status_writes_total",
		Help: "ClusterBait and HoneyEndpoint status updates made to record incidents.",
	})
	flushErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "decoy_incident_flush_errors_total",
		Help: "Failed attempts to record incidents (retried on the next flush).",
	})
)

func init() {
	metrics.Registry.MustRegister(alertsReceived, alertsMerged, alertsDropped, queueDepth, traceErrors, statusWrites, flushErrors)
}
