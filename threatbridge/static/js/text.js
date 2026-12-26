// Numbers, volumes, times and names as the map writes them.
import { cfg } from "./state.js";

// A number with its thousands apart: 1,204.
export const thousands = (v) => v.toLocaleString("en-US");

// Protocols as the server names them (Zeek's service names), as the map shows them (D14).
export const PROTOCOL_ALIASES = { "ftp-data": "ftp", krb_tcp: "krb" };
export const protocolName = (p) => (cfg.protocol_names || {})[p] || p.toUpperCase();

// Text with each timestamp in it kept on one line (D34).
export const TIMESTAMP = /(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)/;

// Times as the page writes them: 2024-05-01T12:00:00Z, with milliseconds only if there are any (D61).
// Those in quotes are part of a query, which stays as it was sent.
export const timesText = (text) => String(text).replace(/(T\d\d:\d\d:\d\d)\.000Z(?!")/g, "$1Z");

// "5.3 GB"; "" when unknown.
export function volume(bytes) {
  if (bytes == null) return "";
  const unit = Math.min(4, Math.max(0, Math.floor(Math.log10(Math.max(bytes, 1) * 1.0005) / 3)));
  const n = bytes / 1000 ** unit;
  return `${unit && n < 99.95 ? n.toFixed(1) : Math.round(n)} ${["B", "kB", "MB", "GB", "TB"][unit]}`;
}
export const bytesText = (bytes) => (bytes == null ? null
  : thousands(bytes) + (bytes < 1000 ? "" : ` (${volume(bytes)})`));

// The accounts of one flow or hop, each once, in order: ["CORP\\alice", ...].
export const accountNames = (accounts) => [...new Set((accounts || []).map((a) => (typeof a === "string" ? a : a.account)))];

// Which events tell a flow's accounts: "4624 (type 10) on DC01 at 12:10:05".
export const accountEvents = (accounts) => accounts.map((a) =>
  `${a.account}: ${a.event}${a.logon_type ? ` (type ${a.logon_type})` : ""} on ${a.host} at ${a.time}`).join("\n");

export function duration(seconds) {
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  const h = Math.floor(seconds / 3600), m = Math.round((seconds % 3600) / 60);
  return m ? `${h} h ${m} min` : `${h} h`;
}

// A cell's text, never read as a formula by a spreadsheet: names in it come from the evidence.
export const cellText = (v) => String(v ?? "").replace(/^(\s*[=+\-@＝＋－＠]|[\t\r\n])/, "'$&");
export const sizeText = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB`
  : `${Math.ceil(n / 1e3)} kB`);

export function pick(from, fields) {
  const out = {};
  for (const k of fields) {
    const v = from[k];
    if (typeof v === "string" || typeof v === "boolean" || Number.isFinite(v)) out[k] = v;
  }
  return out;
}

export const isText = (v) => typeof v === "string";
