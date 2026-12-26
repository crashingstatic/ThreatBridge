// What the server's settings are, and what more than one part of the map changes. What only one
// part changes, that part exports.

export const cfg = {};              // /api/config

export const state = {
  iocTime: null,          // anchor of the root (IOC) event; upper bound for SOC pivots
  localMap: null,         // the opened map whose own marks are shown (D19), or null
  filters: [],            // the analyst's filter expressions, combined with AND (D17)
  queries: [],            // the queries the map was built from, to re-run with the filters
  madeFrom: undefined,    // the evidence it was made from: cfg.evidence then (D50)
  detailsFor: null,       // host shown in the details panel
  flowsFor: null,         // connection whose flows the details panel lists
  lastFlows: null,        // the page of flows listed, to redraw when marks change
  shownRoutes: null,      // the paths between two hosts listed: /api/paths' answer
  shownLine: null,        // the threat line highlighted: /api/threatline's answer
};
