/**
 * IPv6 First-Hop Security Simulation Game
 * =========================================
 * Bildungstool für IT-Auszubildende (Fachinformatiker).
 * Demonstriert IPv6-Sicherheitsmechanismen durch interaktive Paket-Filterung.
 *
 * Architektur:
 * - Spielzustand wird in Refs (packetsRef, healthRef, scoreRef) gehalten,
 *   da requestAnimationFrame keinen Zugriff auf React-State hat.
 * - React-State wird nur für das Rendering aktualisiert.
 * - Paketpositionen werden in Pixel gemessen (x), relativ zur Spielfeldbreite.
 */

import { useState, useEffect, useRef, useCallback } from "react";
import {
  Shield,
  Zap,
  Activity,
  X,
  ChevronRight,
  RotateCcw,
  AlertTriangle,
  Lock,
  Radio,
  Server,
  Wifi,
  Eye,
} from "lucide-react";

// ============================================================
// KONSTANTEN & DATENDEFINITIONEN
// ============================================================

/** Alle bekannten Pakettypen mit Anzeigeeigenschaften */
const PACKET_TYPES = {
  RA: {
    label: "ICMPv6 RA",
    shortLabel: "RA",
    description: "Router Advertisement",
    icmpv6Type: 134,
    filterKey: "RA_GUARD",
    icon: Radio,
    colors: {
      safe: { bg: "rgba(6,78,59,0.85)", border: "rgba(52,211,153,0.5)", text: "#6ee7b7", glow: "rgba(52,211,153,0.3)" },
      malicious: { bg: "rgba(69,10,10,0.9)", border: "rgba(239,68,68,0.7)", text: "#fca5a5", glow: "rgba(239,68,68,0.5)" },
    },
  },
  NS: {
    label: "ICMPv6 NS",
    shortLabel: "NS",
    description: "Neighbor Solicitation",
    icmpv6Type: 135,
    filterKey: "NEIGHBOR_CHECK",
    icon: Wifi,
    colors: {
      safe: { bg: "rgba(23,37,84,0.85)", border: "rgba(96,165,250,0.5)", text: "#93c5fd", glow: "rgba(96,165,250,0.3)" },
      malicious: { bg: "rgba(69,10,10,0.9)", border: "rgba(239,68,68,0.7)", text: "#fca5a5", glow: "rgba(239,68,68,0.5)" },
    },
  },
  NA: {
    label: "ICMPv6 NA",
    shortLabel: "NA",
    description: "Neighbor Advertisement",
    icmpv6Type: 136,
    filterKey: "NEIGHBOR_CHECK",
    icon: Wifi,
    colors: {
      safe: { bg: "rgba(46,16,101,0.85)", border: "rgba(192,132,252,0.5)", text: "#d8b4fe", glow: "rgba(192,132,252,0.3)" },
      malicious: { bg: "rgba(69,10,10,0.9)", border: "rgba(239,68,68,0.7)", text: "#fca5a5", glow: "rgba(239,68,68,0.5)" },
    },
  },
  DHCP: {
    label: "DHCPv6",
    shortLabel: "DHCP",
    description: "DHCPv6 Reply",
    icmpv6Type: null,
    filterKey: "DHCPV6_SHIELD",
    icon: Server,
    colors: {
      safe: { bg: "rgba(69,26,3,0.85)", border: "rgba(251,191,36,0.5)", text: "#fde68a", glow: "rgba(251,191,36,0.3)" },
      malicious: { bg: "rgba(69,10,10,0.9)", border: "rgba(239,68,68,0.7)", text: "#fca5a5", glow: "rgba(239,68,68,0.5)" },
    },
  },
  HTTP: {
    label: "HTTP/TCP",
    shortLabel: "HTTP",
    description: "Regulärer HTTP-Traffic",
    icmpv6Type: null,
    filterKey: null, // Kein Filter nötig
    icon: Activity,
    colors: {
      safe: { bg: "rgba(5,46,22,0.85)", border: "rgba(74,222,128,0.5)", text: "#86efac", glow: "rgba(74,222,128,0.3)" },
      malicious: { bg: "rgba(5,46,22,0.85)", border: "rgba(74,222,128,0.5)", text: "#86efac", glow: "rgba(74,222,128,0.3)" },
    },
  },
};

/** Filter-Module: Jeder Filter kann bestimmte Pakettypen (targets) blockieren */
const FILTER_MODULES = {
  RA_GUARD: {
    id: "RA_GUARD",
    name: "RA-Guard",
    icon: Shield,
    shortDesc: "Blockiert Rogue Router Advertisements",
    longDesc: "Gemäß RFC 6105 blockiert RA-Guard Router Advertisements (ICMPv6 Type 134) auf Ports, die nicht als Router-Uplinks konfiguriert sind.",
    targets: ["RA"],
    beamColor: "rgba(249,115,22,0.9)",
    glowColor: "rgba(249,115,22,0.4)",
    borderClass: "#f97316",
    accentColor: "#f97316",
  },
  DHCPV6_SHIELD: {
    id: "DHCPV6_SHIELD",
    name: "DHCPv6-Shield",
    icon: Lock,
    shortDesc: "Filtert DHCPv6 von nicht-vertrauenswürdigen Quellen",
    longDesc: "DHCPv6-Shield (RFC 7610) lässt nur DHCP-Antworten (Reply, Advertise) von Ports durch, die als vertrauenswürdige Server-Ports konfiguriert sind.",
    targets: ["DHCP"],
    beamColor: "rgba(234,179,8,0.9)",
    glowColor: "rgba(234,179,8,0.4)",
    borderClass: "#eab308",
    accentColor: "#eab308",
  },
  NEIGHBOR_CHECK: {
    id: "NEIGHBOR_CHECK",
    name: "Neighbor-Check",
    icon: Eye,
    shortDesc: "Erkennt gefälschte Neighbor Advertisements",
    longDesc: "Basierend auf SEND (Secure Neighbor Discovery, RFC 3971) oder DAI-Mechanismen werden NA/NS-Pakete gegen bekannte Binding-Tabellen validiert.",
    targets: ["NA", "NS"],
    beamColor: "rgba(168,85,247,0.9)",
    glowColor: "rgba(168,85,247,0.4)",
    borderClass: "#a855f7",
    accentColor: "#a855f7",
  },
};

/** Szenarien: Definieren Paket-Mix, Angriffsrate und empfohlene Filter */
const SCENARIOS = [
  {
    id: 1,
    name: "The Rogue Router",
    subtitle: "Szenario 1",
    threat: "ICMPv6 Type 134 (RA) Spoofing",
    description: "Ein Angreifer im Netz sendet gefälschte Router Advertisements mit hoher Router-Lifetime und eigenem Präfix. Ziel: Zum Default-Gateway werden (Man-in-the-Middle).",
    attackerIP: "2001:db8:bad:dead::1",
    recommendedFilter: "RA_GUARD",
    scoreTarget: 120,
    packetWeights: { RA: 0.55, NS: 0.08, NA: 0.07, DHCP: 0.08, HTTP: 0.22 },
    maliciousRate: 0.50,
    spawnIntervalMs: 2800,
  },
  {
    id: 2,
    name: "Address Exhaustion",
    subtitle: "Szenario 2",
    threat: "DHCPv6 Starvation Attack",
    description: "Ein Angreifer flutet das Netz mit DHCPv6-SOLICIT-Paketen (Rapid Commit), die gefälschte DUIDs verwenden. Ziel: Den Adresspool des legitimen DHCP-Servers erschöpfen.",
    attackerIP: "fe80::bad:c0de:dead:beef",
    recommendedFilter: "DHCPV6_SHIELD",
    scoreTarget: 150,
    packetWeights: { RA: 0.05, NS: 0.08, NA: 0.05, DHCP: 0.65, HTTP: 0.17 },
    maliciousRate: 0.55,
    spawnIntervalMs: 1800,
  },
  {
    id: 3,
    name: "NDP Poisoning",
    subtitle: "Szenario 3",
    threat: "NDP Cache Poisoning / NA-Spoofing",
    description: "Gefälschte Neighbor Advertisements mit gesetztem Override-Flag versuchen, die Neighbor-Cache-Einträge legitimer Hosts zu überschreiben. Führt zu Traffic-Umleitung.",
    attackerIP: "fe80::a11:3c3c:1337:1337",
    recommendedFilter: "NEIGHBOR_CHECK",
    scoreTarget: 180,
    packetWeights: { RA: 0.08, NS: 0.15, NA: 0.52, DHCP: 0.05, HTTP: 0.20 },
    maliciousRate: 0.52,
    spawnIntervalMs: 2000,
  },
];

// ============================================================
// HILFSFUNKTIONEN: PAKET-GENERIERUNG
// ============================================================

/** Wählt zufällig einen Pakettyp basierend auf gewichteter Wahrscheinlichkeit */
function weightedRandomType(weights) {
  const rand = Math.random();
  let cumulative = 0;
  for (const [type, weight] of Object.entries(weights)) {
    cumulative += weight;
    if (rand < cumulative) return type;
  }
  return "HTTP";
}

/** Generiert einen simulierten IPv6-Header-Datensatz für die Detailansicht */
function generateHeaderAnalysis(type, isMalicious, sourceIP) {
  const typeInfo = PACKET_TYPES[type];
  const dstIP = isMalicious ? "ff02::1" : "fe80::1";

  const typeSpecific = {
    RA: {
      "ICMPv6 Type": `134 (Router Advertisement)`,
      "Router Lifetime": isMalicious ? "9000s ⚠ (ungewöhnlich hoch)" : "1800s",
      "M-Flag (Managed)": isMalicious ? "1 ⚠ (DHCP-Forced)" : "0",
      "O-Flag (Other)": isMalicious ? "1" : "0",
      Präfix: isMalicious ? "2001:db8:attacker::/64 ⚠" : "2001:db8:legit::/64",
      Verdacht: isMalicious ? "HOCH — Nicht autorisierter Port, hohe Lifetime" : "GERING — Bekannter Router-Uplink",
    },
    NS: {
      "ICMPv6 Type": "135 (Neighbor Solicitation)",
      "Target Address": "2001:db8::c0ff:ee",
      "Source Link-Layer": isMalicious ? "aa:bb:cc:dd:ee:ff ⚠ (unbekannt)" : "00:1a:2b:3c:4d:5e",
      Verdacht: isMalicious ? "MITTEL — Unbekannte Quell-MAC, kein vorheriger NS" : "GERING — Normaler ARP-Ersatz",
    },
    NA: {
      "ICMPv6 Type": "136 (Neighbor Advertisement)",
      "S-Flag (Solicited)": isMalicious ? "0 ⚠ (Unsolicited!)" : "1",
      "O-Flag (Override)": isMalicious ? "1 ⚠ (Cache-Überschreibung!)" : "0",
      "R-Flag (Router)": isMalicious ? "0 ⚠" : "1",
      Verdacht: isMalicious ? "HOCH — Override+Unsolicited: klassisches Cache-Poisoning" : "GERING — Antwort auf vorherigen NS",
    },
    DHCP: {
      "DHCPv6 Typ": isMalicious ? "SOLICIT (Rapid Commit) ⚠" : "REQUEST",
      "DUID (Client-ID)": isMalicious ? `00:03:xx:xx:xx (gefälscht) ⚠` : "00:01:00:01:xx:xx (gültig)",
      "Transaction-ID": Math.floor(Math.random() * 0xffffff).toString(16).padStart(6, "0").toUpperCase(),
      "Rapid-Commit Option": isMalicious ? "Gesetzt ⚠ (Flood-Vektor)" : "Nicht gesetzt",
      Verdacht: isMalicious ? "HOCH — Flood-Pattern, geklonte/randomisierte DUIDs" : "GERING",
    },
    HTTP: {
      "Transport": "TCP",
      "Methode": "GET /index.html HTTP/1.1",
      "Host": "example.com",
      Verdacht: "KEINE — Regulärer Anwendungsverkehr",
    },
  };

  return {
    "Src IP": sourceIP,
    "Dst IP": dstIP,
    "Hop Limit": isMalicious ? "255 ⚠" : "64",
    "Next Header": typeInfo.icmpv6Type ? "58 (ICMPv6)" : "6 (TCP)",
    ...typeSpecific[type],
  };
}

/** Erstellt ein vollständiges Paket-Objekt */
function spawnPacket(id, scenario) {
  const type = weightedRandomType(scenario.packetWeights);
  const typeInfo = PACKET_TYPES[type];

  // HTTP-Pakete sind nie bösartig
  const canBeMalicious = typeInfo.filterKey !== null;
  const isMalicious = canBeMalicious && Math.random() < scenario.maliciousRate;

  const sourceIP = isMalicious
    ? scenario.attackerIP
    : `fe80::${Math.floor(Math.random() * 9999).toString(16)}:${Math.floor(Math.random() * 9999).toString(16)}`;

  return {
    id,
    type,
    source_ip: sourceIP,
    is_malicious: isMalicious,
    x: -130,                                  // Startposition außerhalb links
    lane: Math.floor(Math.random() * 5),      // Spur 0–4
    speed: 1.2 + Math.random() * 0.8,         // Pixel pro Frame
    destroyed: false,
    reached_end: false,
    header_analysis: generateHeaderAnalysis(type, isMalicious, sourceIP),
  };
}

// ============================================================
// SUBKOMPONENTEN
// ============================================================

/** Einzelnes Paket im Spielfeld */
function PacketCard({ packet, containerWidth, onClick }) {
  const typeInfo = PACKET_TYPES[packet.type];
  const c = packet.is_malicious ? typeInfo.colors.malicious : typeInfo.colors.safe;
  const laneH = 100 / 5;
  const topPct = packet.lane * laneH + laneH / 2 - 3.5;
  const leftPct = Math.max(0, (packet.x / containerWidth) * 100);
  const IconComp = typeInfo.icon;

  return (
    <div
      className="absolute cursor-pointer"
      style={{
        left: `${leftPct}%`,
        top: `${topPct}%`,
        zIndex: 10,
        transform: "translateY(-50%)",
      }}
      onClick={() => onClick(packet)}
    >
      <div
        style={{
          background: c.bg,
          border: `1px solid ${c.border}`,
          color: c.text,
          boxShadow: `0 0 10px 2px ${c.glow}, 0 0 4px 1px ${c.glow}`,
          animation: packet.is_malicious
            ? "maliciousPulse 0.9s ease-in-out infinite"
            : "safeGlow 2.5s ease-in-out infinite",
          backdropFilter: "blur(4px)",
          borderRadius: "8px",
          padding: "4px 8px",
          minWidth: "72px",
          transition: "none",
          userSelect: "none",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "4px", fontSize: "11px", fontFamily: "monospace", fontWeight: "bold" }}>
          <span style={{ fontSize: "9px", opacity: 0.9 }}>{packet.is_malicious ? "⚠" : "▶"}</span>
          <span>{typeInfo.shortLabel}</span>
        </div>
        <div style={{ fontSize: "9px", opacity: 0.6, maxWidth: "90px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {packet.source_ip.substring(0, 14)}…
        </div>
      </div>
    </div>
  );
}

/** Explosions-Effekt wenn ein Paket zerstört wird */
function BlastEffect({ x, y, onDone }) {
  useEffect(() => {
    const t = setTimeout(onDone, 700);
    return () => clearTimeout(t);
  }, []);
  return (
    <div style={{ position: "absolute", left: x - 16, top: `${y}%`, transform: "translateY(-50%)", zIndex: 20, pointerEvents: "none" }}>
      <div style={{ fontSize: "28px", animation: "blast 0.7s ease-out forwards" }}>💥</div>
    </div>
  );
}

/** Vertikale Filter-Trennwand mit Bezeichnung */
function FilterWall({ index, filter, positionPct, onRemove }) {
  const mod = filter ? FILTER_MODULES[filter] : null;
  const IconComp = mod?.icon;

  return (
    <div
      style={{
        position: "absolute",
        top: 0,
        bottom: 0,
        left: `${positionPct}%`,
        transform: "translateX(-50%)",
        zIndex: 5,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
      }}
    >
      {/* Vertikale Lichtlinie */}
      <div
        style={{
          width: "3px",
          height: "100%",
          background: mod
            ? `linear-gradient(to bottom, transparent 0%, ${mod.beamColor} 30%, ${mod.beamColor} 70%, transparent 100%)`
            : "linear-gradient(to bottom, transparent, rgba(148,163,184,0.2), transparent)",
          boxShadow: mod ? `0 0 16px 6px ${mod.glowColor}` : "none",
          animation: mod ? "wallPulse 2s ease-in-out infinite" : "none",
        }}
      />

      {/* Filter-Badge oben an der Wand */}
      <div
        style={{
          position: "absolute",
          top: "8px",
          transform: "translateX(-50%)",
          background: "rgba(2,6,23,0.92)",
          border: `1px solid ${mod ? mod.accentColor + "80" : "rgba(71,85,105,0.4)"}`,
          borderRadius: "8px",
          padding: "6px 8px",
          minWidth: "88px",
          textAlign: "center",
          boxShadow: mod ? `0 0 12px ${mod.glowColor}` : "none",
          backdropFilter: "blur(6px)",
          cursor: mod ? "pointer" : "default",
          userSelect: "none",
          fontFamily: "monospace",
        }}
        onClick={() => mod && onRemove(index)}
        title={mod ? "Klicken zum Entfernen" : ""}
      >
        {mod ? (
          <>
            <div style={{ fontSize: "10px", color: mod.accentColor, fontWeight: "bold" }}>
              {mod.name}
            </div>
            <div style={{ fontSize: "9px", color: "rgba(148,163,184,0.7)", marginTop: "2px" }}>
              ✕ entfernen
            </div>
          </>
        ) : (
          <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.6)" }}>
            Slot {index + 1}<br />
            <span style={{ fontSize: "8px" }}>— leer —</span>
          </div>
        )}
      </div>

      {/* Slot-Nummer unten */}
      <div
        style={{
          position: "absolute",
          bottom: "8px",
          fontSize: "10px",
          color: mod ? mod.accentColor + "99" : "rgba(71,85,105,0.4)",
          fontFamily: "monospace",
        }}
      >
        F{index + 1}
      </div>
    </div>
  );
}

/** Detail-Modal bei Paket-Klick */
function PacketModal({ packet, onClose }) {
  if (!packet) return null;
  const typeInfo = PACKET_TYPES[packet.type];
  const isMal = packet.is_malicious;
  const c = isMal ? typeInfo.colors.malicious : typeInfo.colors.safe;

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.75)",
        backdropFilter: "blur(4px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 100,
      }}
      onClick={onClose}
    >
      <div
        style={{
          background: "rgba(2,6,23,0.97)",
          border: `1px solid ${c.border}`,
          borderRadius: "12px",
          padding: "24px",
          maxWidth: "480px",
          width: "90%",
          boxShadow: `0 0 40px ${c.glow}`,
          fontFamily: "monospace",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Titel */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
          <div>
            <div style={{ fontSize: "14px", fontWeight: "bold", color: c.text, marginBottom: "4px" }}>
              {isMal ? "⚠ BÖSARTIGES PAKET ERKANNT" : "✓ LEGITIMES PAKET"}
            </div>
            <div style={{ fontSize: "11px", color: "rgba(148,163,184,0.7)" }}>
              {typeInfo.label} · {typeInfo.description}
              {typeInfo.icmpv6Type && ` · ICMPv6 Type ${typeInfo.icmpv6Type}`}
            </div>
          </div>
          <button
            onClick={onClose}
            style={{ background: "none", border: "none", color: "rgba(148,163,184,0.6)", cursor: "pointer", padding: "4px" }}
          >
            <X size={18} />
          </button>
        </div>

        {/* Header-Tabelle */}
        <div
          style={{
            background: "rgba(15,23,42,0.8)",
            border: "1px solid rgba(51,65,85,0.5)",
            borderRadius: "8px",
            padding: "12px",
            marginBottom: "16px",
          }}
        >
          <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.8)", textTransform: "uppercase", letterSpacing: "0.1em", marginBottom: "8px" }}>
            IPv6 Paket-Header Analyse
          </div>
          {Object.entries(packet.header_analysis).map(([k, v]) => (
            <div key={k} style={{ display: "flex", gap: "8px", fontSize: "10px", marginBottom: "3px" }}>
              <span style={{ color: "rgba(100,116,139,0.8)", minWidth: "110px", flexShrink: 0 }}>{k}:</span>
              <span style={{
                color: v?.toString().includes("⚠")
                  ? "#fca5a5"
                  : v?.toString().startsWith("HOCH")
                  ? "#fca5a5"
                  : v?.toString().startsWith("MITTEL")
                  ? "#fde68a"
                  : "#cbd5e1",
              }}>
                {v}
              </span>
            </div>
          ))}
        </div>

        {/* Erklärungstext */}
        <div
          style={{
            background: isMal ? "rgba(69,10,10,0.4)" : "rgba(5,46,22,0.3)",
            border: `1px solid ${c.border}`,
            borderRadius: "8px",
            padding: "12px",
            fontSize: "11px",
            color: c.text,
            lineHeight: "1.6",
          }}
        >
          {isMal
            ? `Dieses Paket weist Merkmale eines Angriffs auf. Der korrekte Schutz ist ein aktiver ${typeInfo.filterKey ? FILTER_MODULES[typeInfo.filterKey]?.name : "Filter"} in einem der drei Slots.`
            : "Dieses Paket entspricht dem erwarteten Netzwerkverhalten und ist kein Angriff. Es sollte passieren dürfen."}
        </div>

        {typeInfo.icmpv6Type && (
          <div style={{ fontSize: "9px", color: "rgba(71,85,105,0.7)", marginTop: "10px" }}>
            Referenz: RFC 4861 (NDP) · RFC 6105 (RA-Guard) · RFC 3971 (SEND)
          </div>
        )}
      </div>
    </div>
  );
}

/** Einblendbare Benachrichtigung (Toast) */
function Toast({ text, color }) {
  return (
    <div
      style={{
        background: "rgba(2,6,23,0.92)",
        border: "1px solid rgba(51,65,85,0.6)",
        borderRadius: "8px",
        padding: "6px 12px",
        fontSize: "11px",
        fontFamily: "monospace",
        color,
        backdropFilter: "blur(4px)",
        animation: "toastIn 0.25s ease-out",
        whiteSpace: "nowrap",
      }}
    >
      {text}
    </div>
  );
}

// ============================================================
// HAUPTKOMPONENTE
// ============================================================

export default function IPv6SecurityGame() {
  // --- React-State (für das Rendering) ---
  const [renderPackets, setRenderPackets] = useState([]);
  const [activeFilters, setActiveFilters] = useState([null, null, null]); // 3 Slots
  const [networkHealth, setNetworkHealth] = useState(100);
  const [score, setScore] = useState(0);
  const [scenarioIdx, setScenarioIdx] = useState(0);
  const [gameState, setGameState] = useState("intro"); // intro | playing | gameover | victory | complete
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [blastEffects, setBlastEffects] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [stats, setStats] = useState({ blocked: 0, missed: 0 });

  // --- Refs für den Game-Loop (Zugriff ohne Re-Render) ---
  const packetsRef = useRef([]);
  const healthRef = useRef(100);
  const scoreRef = useRef(0);
  const activeFiltersRef = useRef([null, null, null]);
  const packetIdRef = useRef(0);
  const rafRef = useRef(null);
  const spawnRef = useRef(null);
  const containerRef = useRef(null);
  const gameStateRef = useRef("intro");
  const scenarioIdxRef = useRef(0);

  // Synchronisiere activeFilters-State mit Ref (Ref wird im rAF gelesen)
  useEffect(() => {
    activeFiltersRef.current = activeFilters;
  }, [activeFilters]);

  const scenario = SCENARIOS[scenarioIdx];

  // Filter-Wandpositionen in Prozent der Spielfeldbreite
  const WALL_POSITIONS = [27, 52, 77];

  // ============================================================
  // TOAST-SYSTEM
  // ============================================================

  const showToast = useCallback((text, color = "#6ee7b7") => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, text, color }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 2800);
  }, []);

  // ============================================================
  // SPIELLOGIK
  // ============================================================

  /** Startet oder setzt das Spiel zurück */
  const startGame = useCallback((sIdx = 0) => {
    // Refs zurücksetzen
    packetsRef.current = [];
    healthRef.current = 100;
    scoreRef.current = 0;
    packetIdRef.current = 0;
    gameStateRef.current = "playing";
    scenarioIdxRef.current = sIdx;

    // State zurücksetzen
    setRenderPackets([]);
    setNetworkHealth(100);
    setScore(0);
    setBlastEffects([]);
    setToasts([]);
    setStats({ blocked: 0, missed: 0 });
    setActiveFilters([null, null, null]);
    activeFiltersRef.current = [null, null, null];
    setScenarioIdx(sIdx);
    setGameState("playing");
  }, []);

  /** Wechselt in das nächste Szenario */
  const advanceScenario = useCallback(() => {
    const next = scenarioIdxRef.current + 1;
    if (next >= SCENARIOS.length) {
      setGameState("complete");
      gameStateRef.current = "complete";
      return;
    }
    packetsRef.current = [];
    setRenderPackets([]);
    setBlastEffects([]);
    scenarioIdxRef.current = next;
    setScenarioIdx(next);
    setGameState("playing");
    gameStateRef.current = "playing";
  }, []);

  // ============================================================
  // GAME LOOP (requestAnimationFrame)
  // ============================================================

  useEffect(() => {
    if (gameState !== "playing") {
      cancelAnimationFrame(rafRef.current);
      clearInterval(spawnRef.current);
      return;
    }

    const currentScenario = SCENARIOS[scenarioIdxRef.current];

    // Paket-Spawner
    const doSpawn = () => {
      if (gameStateRef.current !== "playing") return;
      const id = ++packetIdRef.current;
      packetsRef.current = [...packetsRef.current, spawnPacket(id, currentScenario)];
    };
    doSpawn(); // Sofort erstes Paket spawnen
    spawnRef.current = setInterval(doSpawn, currentScenario.spawnIntervalMs);

    // Animation Frame Loop
    const tick = () => {
      if (gameStateRef.current !== "playing") return;

      const containerWidth = containerRef.current?.offsetWidth || 800;
      const filters = activeFiltersRef.current;
      const wallPositionsPx = WALL_POSITIONS.map((p) => (p / 100) * containerWidth);

      let localHealthDelta = 0;
      let localScoreDelta = 0;
      const newBlasts = [];
      let blockedDelta = 0;
      let missedDelta = 0;

      // Alle Pakete aktualisieren
      const updated = packetsRef.current
        .map((p) => {
          if (p.destroyed || p.reached_end) return p;
          const newX = p.x + p.speed * 2;

          // Filter-Kollision prüfen
          for (let i = 0; i < wallPositionsPx.length; i++) {
            const wallX = wallPositionsPx[i];
            const filterKey = filters[i];
            if (p.x < wallX && newX >= wallX && filterKey) {
              const mod = FILTER_MODULES[filterKey];
              if (mod && mod.targets.includes(p.type) && p.is_malicious) {
                // Paket blockiert!
                const laneH = 100 / 5;
                const yPct = p.lane * laneH + laneH / 2;
                newBlasts.push({ id: Date.now() + Math.random(), x: wallX, y: yPct });
                localScoreDelta += 10;
                blockedDelta++;
                // Toast asynchron (kein direkter State-Aufruf im rAF)
                setTimeout(() => {
                  showToast(`+10 · ${mod.name} blockierte ${PACKET_TYPES[p.type].label}`, "#4ade80");
                }, 0);
                return { ...p, x: newX, destroyed: true };
              }
            }
          }

          // Hat das Paket das rechte Ende erreicht?
          if (newX > containerWidth + 60) {
            if (p.is_malicious) {
              localHealthDelta -= 10;
              missedDelta++;
              setTimeout(() => {
                showToast(`-10 HP · ${PACKET_TYPES[p.type].label} durchgedrungen!`, "#f87171");
              }, 0);
            }
            return { ...p, x: newX, reached_end: true };
          }

          return { ...p, x: newX };
        })
        .filter((p) => !p.reached_end && !p.destroyed);

      packetsRef.current = updated;

      // Health aktualisieren
      if (localHealthDelta !== 0) {
        healthRef.current = Math.max(0, Math.min(100, healthRef.current + localHealthDelta));
        setNetworkHealth(healthRef.current);
        if (healthRef.current <= 0) {
          gameStateRef.current = "gameover";
          setGameState("gameover");
          return;
        }
      }

      // Score aktualisieren
      if (localScoreDelta !== 0) {
        scoreRef.current += localScoreDelta;
        setScore(scoreRef.current);

        // Szenario-Ziel erreicht?
        if (scoreRef.current >= currentScenario.scoreTarget) {
          gameStateRef.current = "victory";
          setGameState("victory");
          return;
        }
      }

      // Blast-Effekte hinzufügen
      if (newBlasts.length > 0) {
        setBlastEffects((prev) => [...prev, ...newBlasts]);
      }

      // Statistiken
      if (blockedDelta > 0 || missedDelta > 0) {
        setStats((s) => ({ blocked: s.blocked + blockedDelta, missed: s.missed + missedDelta }));
      }

      // Render-State synchronisieren
      setRenderPackets([...packetsRef.current]);

      rafRef.current = requestAnimationFrame(tick);
    };

    rafRef.current = requestAnimationFrame(tick);

    return () => {
      cancelAnimationFrame(rafRef.current);
      clearInterval(spawnRef.current);
    };
  }, [gameState, scenarioIdx]);

  // ============================================================
  // FILTER-VERWALTUNG
  // ============================================================

  const addFilter = (filterKey) => {
    if (activeFilters.includes(filterKey)) {
      showToast("Dieser Filter ist bereits aktiv.", "#fde68a");
      return;
    }
    const emptyIdx = activeFilters.findIndex((f) => f === null);
    if (emptyIdx === -1) {
      showToast("Alle Slots belegt! Zuerst einen Filter entfernen.", "#fde68a");
      return;
    }
    const next = [...activeFilters];
    next[emptyIdx] = filterKey;
    setActiveFilters(next);
    activeFiltersRef.current = next;
    showToast(`${FILTER_MODULES[filterKey].name} → Slot ${emptyIdx + 1} aktiviert`, "#38bdf8");
  };

  const removeFilter = (slotIdx) => {
    const next = [...activeFilters];
    next[slotIdx] = null;
    setActiveFilters(next);
    activeFiltersRef.current = next;
  };

  const containerWidth = containerRef.current?.offsetWidth || 800;
  const healthColor =
    networkHealth > 60 ? "#4ade80" : networkHealth > 30 ? "#facc15" : "#f87171";

  // ============================================================
  // RENDER
  // ============================================================

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "radial-gradient(ellipse at 20% 0%, #0f172a 0%, #020617 60%)",
        color: "white",
        fontFamily: "monospace",
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
      }}
    >
      {/* === CSS-ANIMATIONEN === */}
      <style>{`
        @keyframes maliciousPulse {
          0%, 100% { box-shadow: 0 0 8px 2px rgba(239,68,68,0.45); }
          50% { box-shadow: 0 0 18px 7px rgba(239,68,68,0.75); }
        }
        @keyframes safeGlow {
          0%, 100% { box-shadow: 0 0 5px 1px rgba(52,211,153,0.2); }
          50% { box-shadow: 0 0 10px 3px rgba(52,211,153,0.45); }
        }
        @keyframes wallPulse {
          0%, 100% { opacity: 0.75; }
          50% { opacity: 1; }
        }
        @keyframes blast {
          0%   { transform: scale(0.5) translateY(0); opacity: 1; }
          60%  { transform: scale(2.2) translateY(-8px); opacity: 0.9; }
          100% { transform: scale(3) translateY(-16px); opacity: 0; }
        }
        @keyframes toastIn {
          from { transform: translateX(16px); opacity: 0; }
          to   { transform: translateX(0); opacity: 1; }
        }
        @keyframes gridDrift {
          from { background-position: 0 0; }
          to   { background-position: 40px 40px; }
        }
        @keyframes scanLine {
          0%   { top: -2%; opacity: 0; }
          5%   { opacity: 1; }
          95%  { opacity: 1; }
          100% { top: 102%; opacity: 0; }
        }
        @keyframes healthBlink {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.6; }
        }
        @keyframes fadeUp {
          from { opacity: 0; transform: translateY(12px); }
          to   { opacity: 1; transform: translateY(0); }
        }
        @keyframes overlayFade {
          from { opacity: 0; }
          to { opacity: 1; }
        }
      `}</style>

      {/* ======================================================
          HEADER
      ====================================================== */}
      <header
        style={{
          borderBottom: "1px solid rgba(30,41,59,0.7)",
          padding: "10px 20px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          background: "rgba(2,6,23,0.85)",
          backdropFilter: "blur(8px)",
          flexShrink: 0,
          zIndex: 30,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <Shield size={18} style={{ color: "#38bdf8" }} />
          <span style={{ color: "#38bdf8", fontWeight: "bold", fontSize: "13px", letterSpacing: "0.08em" }}>
            IPv6 FIRST-HOP SECURITY
          </span>
          <span style={{ color: "rgba(100,116,139,0.7)", fontSize: "11px" }}>
            ·&nbsp;{scenario.subtitle}: <span style={{ color: "rgba(148,163,184,0.9)" }}>{scenario.name}</span>
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "24px" }}>
          {/* Score */}
          <div style={{ textAlign: "center" }}>
            <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.8)", textTransform: "uppercase", letterSpacing: "0.1em" }}>Score</div>
            <div style={{ color: "#facc15", fontWeight: "bold", fontSize: "16px" }}>{score}</div>
          </div>

          {/* Ziel */}
          <div style={{ textAlign: "center" }}>
            <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.8)", textTransform: "uppercase", letterSpacing: "0.1em" }}>Ziel</div>
            <div style={{ color: "rgba(148,163,184,0.7)", fontSize: "14px" }}>{scenario.scoreTarget}</div>
          </div>

          {/* Network Health */}
          <div style={{ width: "180px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: "9px", marginBottom: "4px" }}>
              <span style={{ color: "rgba(100,116,139,0.8)", textTransform: "uppercase", letterSpacing: "0.1em" }}>Network Health</span>
              <span
                style={{
                  color: healthColor,
                  animation: networkHealth < 30 ? "healthBlink 0.6s ease-in-out infinite" : "none",
                }}
              >
                {networkHealth}%
              </span>
            </div>
            <div style={{ height: "6px", background: "rgba(30,41,59,0.8)", borderRadius: "9999px", overflow: "hidden" }}>
              <div
                style={{
                  height: "100%",
                  width: `${networkHealth}%`,
                  background: `linear-gradient(90deg, ${healthColor}aa, ${healthColor})`,
                  borderRadius: "9999px",
                  transition: "width 0.4s ease, background 0.4s ease",
                  boxShadow: `0 0 8px 2px ${healthColor}55`,
                }}
              />
            </div>
          </div>

          {/* Blocked / Missed */}
          <div style={{ display: "flex", gap: "16px", fontSize: "11px" }}>
            <div style={{ textAlign: "center" }}>
              <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.8)" }}>BLOCKED</div>
              <div style={{ color: "#4ade80" }}>{stats.blocked}</div>
            </div>
            <div style={{ textAlign: "center" }}>
              <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.8)" }}>MISSED</div>
              <div style={{ color: "#f87171" }}>{stats.missed}</div>
            </div>
          </div>
        </div>
      </header>

      {/* ======================================================
          HAUPTBEREICH: SIDEBAR + SPIELFELD
      ====================================================== */}
      <div style={{ display: "flex", flex: 1, overflow: "hidden" }}>

        {/* === SIDEBAR: Filter-Module === */}
        <aside
          style={{
            width: "180px",
            flexShrink: 0,
            borderRight: "1px solid rgba(30,41,59,0.6)",
            padding: "16px 12px",
            background: "rgba(2,6,23,0.7)",
            display: "flex",
            flexDirection: "column",
            gap: "10px",
            overflowY: "auto",
          }}
        >
          <div style={{ fontSize: "9px", color: "rgba(100,116,139,0.7)", textTransform: "uppercase", letterSpacing: "0.12em", marginBottom: "4px" }}>
            Filter-Module
          </div>

          {Object.values(FILTER_MODULES).map((mod) => {
            const isActive = activeFilters.includes(mod.id);
            const IconComp = mod.icon;
            return (
              <button
                key={mod.id}
                onClick={() => !isActive && addFilter(mod.id)}
                style={{
                  background: isActive ? "rgba(15,23,42,0.4)" : "rgba(15,23,42,0.7)",
                  border: `1px solid ${isActive ? "rgba(51,65,85,0.3)" : mod.accentColor + "55"}`,
                  borderRadius: "10px",
                  padding: "10px",
                  textAlign: "left",
                  cursor: isActive ? "default" : "pointer",
                  opacity: isActive ? 0.45 : 1,
                  transition: "all 0.2s",
                  boxShadow: isActive ? "none" : `0 0 8px ${mod.glowColor}`,
                  fontFamily: "monospace",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: "6px", marginBottom: "4px" }}>
                  <IconComp size={13} style={{ color: isActive ? "rgba(100,116,139,0.5)" : mod.accentColor }} />
                  <span style={{ fontSize: "11px", fontWeight: "bold", color: isActive ? "rgba(100,116,139,0.5)" : "white" }}>
                    {mod.name}
                  </span>
                </div>
                <div style={{ fontSize: "9px", color: "rgba(148,163,184,0.55)", lineHeight: "1.4" }}>
                  {mod.shortDesc}
                </div>
                {isActive && (
                  <div style={{ fontSize: "9px", color: mod.accentColor + "88", marginTop: "4px" }}>✓ Aktiv in Slot</div>
                )}
              </button>
            );
          })}

          {/* Hinweis */}
          <div
            style={{
              marginTop: "auto",
              padding: "10px",
              background: "rgba(15,23,42,0.5)",
              border: "1px solid rgba(51,65,85,0.3)",
              borderRadius: "8px",
              fontSize: "9px",
              color: "rgba(100,116,139,0.7)",
              lineHeight: "1.5",
            }}
          >
            <div style={{ color: "rgba(148,163,184,0.7)", marginBottom: "4px" }}>💡 Tipp</div>
            Klicke einen Filter um ihn zu aktivieren. Klicke auf ein Paket für die Header-Analyse.
            <div style={{ marginTop: "6px", color: "rgba(100,116,139,0.5)" }}>
              Ziel: {scenario.scoreTarget} Punkte
            </div>
          </div>
        </aside>

        {/* === SPIELFELD === */}
        <main
          ref={containerRef}
          style={{ flex: 1, position: "relative", overflow: "hidden" }}
        >
          {/* Animiertes Grid */}
          <div
            style={{
              position: "absolute",
              inset: 0,
              backgroundImage:
                "linear-gradient(rgba(6,182,212,0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(6,182,212,0.07) 1px, transparent 1px)",
              backgroundSize: "40px 40px",
              animation: "gridDrift 6s linear infinite",
              pointerEvents: "none",
            }}
          />

          {/* Scan-Linie */}
          <div
            style={{
              position: "absolute",
              left: 0,
              right: 0,
              height: "1px",
              background: "linear-gradient(90deg, transparent, rgba(6,182,212,0.18), transparent)",
              animation: "scanLine 10s linear infinite",
              pointerEvents: "none",
              zIndex: 2,
            }}
          />

          {/* Spur-Trennlinien */}
          {[0, 1, 2, 3, 4].map((lane) => {
            const laneH = 100 / 5;
            const top = lane * laneH + laneH / 2;
            return (
              <div
                key={lane}
                style={{
                  position: "absolute",
                  left: "5%",
                  right: "5%",
                  top: `${top}%`,
                  height: "1px",
                  background: "linear-gradient(90deg, transparent, rgba(30,41,59,0.4), transparent)",
                  pointerEvents: "none",
                }}
              />
            );
          })}

          {/* Quelle (links) */}
          <div
            style={{
              position: "absolute",
              left: "8px",
              top: "50%",
              transform: "translateY(-50%)",
              zIndex: 10,
              textAlign: "center",
              fontFamily: "monospace",
            }}
          >
            <div
              style={{
                background: "rgba(15,23,42,0.85)",
                border: "1px solid rgba(51,65,85,0.5)",
                borderRadius: "8px",
                padding: "8px 6px",
                fontSize: "9px",
                color: "rgba(148,163,184,0.6)",
              }}
            >
              <div style={{ marginBottom: "2px" }}>🌐</div>
              <div>INTERNET</div>
              <div style={{ color: "rgba(100,116,139,0.5)" }}>src</div>
            </div>
          </div>

          {/* Ziel (rechts) */}
          <div
            style={{
              position: "absolute",
              right: "8px",
              top: "50%",
              transform: "translateY(-50%)",
              zIndex: 10,
              textAlign: "center",
              fontFamily: "monospace",
            }}
          >
            <div
              style={{
                background: "rgba(15,23,42,0.85)",
                border: "1px solid rgba(6,182,212,0.3)",
                borderRadius: "8px",
                padding: "8px 6px",
                fontSize: "9px",
                color: "rgba(6,182,212,0.8)",
                boxShadow: "0 0 10px rgba(6,182,212,0.1)",
              }}
            >
              <div style={{ marginBottom: "2px" }}>🖧</div>
              <div>NETZ</div>
              <div style={{ color: "rgba(6,182,212,0.4)" }}>dst</div>
            </div>
          </div>

          {/* Filter-Wände */}
          {WALL_POSITIONS.map((pos, idx) => (
            <FilterWall
              key={idx}
              index={idx}
              filter={activeFilters[idx]}
              positionPct={pos}
              onRemove={removeFilter}
            />
          ))}

          {/* Pakete */}
          {renderPackets.map((p) => (
            <PacketCard
              key={p.id}
              packet={p}
              containerWidth={containerWidth}
              onClick={setSelectedPacket}
            />
          ))}

          {/* Explosions-Effekte */}
          {blastEffects.map((e) => (
            <BlastEffect
              key={e.id}
              x={e.x}
              y={e.y}
              onDone={() => setBlastEffects((prev) => prev.filter((b) => b.id !== e.id))}
            />
          ))}

          {/* Toasts (oben rechts) */}
          <div
            style={{
              position: "absolute",
              top: "12px",
              right: "12px",
              display: "flex",
              flexDirection: "column",
              gap: "6px",
              zIndex: 25,
              alignItems: "flex-end",
            }}
          >
            {toasts.map((t) => (
              <Toast key={t.id} text={t.text} color={t.color} />
            ))}
          </div>

          {/* ================================================
              OVERLAYS
          ================================================ */}

          {/* INTRO */}
          {gameState === "intro" && (
            <div
              style={{
                position: "absolute",
                inset: 0,
                background: "rgba(2,6,23,0.94)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                zIndex: 50,
                animation: "overlayFade 0.3s ease-out",
              }}
            >
              <div style={{ textAlign: "center", maxWidth: "520px", padding: "0 24px", animation: "fadeUp 0.4s ease-out" }}>
                <Shield size={52} style={{ color: "#38bdf8", margin: "0 auto 16px" }} />
                <h1 style={{ fontSize: "22px", fontWeight: "bold", marginBottom: "8px", color: "white" }}>
                  IPv6 First-Hop Security
                </h1>
                <p style={{ color: "rgba(148,163,184,0.7)", fontSize: "12px", lineHeight: "1.7", marginBottom: "20px" }}>
                  Schütze das Netzwerk vor IPv6-Angriffen. Aktiviere die richtigen <strong style={{ color: "#38bdf8" }}>Filter-Module</strong> (Sidebar) und platziere sie in die Slots, um bösartige Pakete zu blockieren, bevor sie das Netz erreichen.
                </p>

                {/* Szenarien-Übersicht */}
                <div
                  style={{
                    background: "rgba(15,23,42,0.8)",
                    border: "1px solid rgba(51,65,85,0.5)",
                    borderRadius: "10px",
                    padding: "16px",
                    marginBottom: "20px",
                    textAlign: "left",
                  }}
                >
                  {SCENARIOS.map((s, i) => (
                    <div key={s.id} style={{ marginBottom: i < SCENARIOS.length - 1 ? "10px" : 0 }}>
                      <div style={{ fontSize: "11px", fontWeight: "bold", color: ["#38bdf8", "#facc15", "#a78bfa"][i], marginBottom: "2px" }}>
                        {s.subtitle}: {s.name}
                      </div>
                      <div style={{ fontSize: "10px", color: "rgba(148,163,184,0.6)" }}>{s.description}</div>
                    </div>
                  ))}
                </div>

                <button
                  onClick={() => startGame(0)}
                  style={{
                    padding: "12px 32px",
                    background: "linear-gradient(135deg, #0369a1, #0e7490)",
                    border: "1px solid rgba(6,182,212,0.4)",
                    borderRadius: "8px",
                    color: "white",
                    fontFamily: "monospace",
                    fontWeight: "bold",
                    fontSize: "13px",
                    cursor: "pointer",
                    boxShadow: "0 0 20px rgba(6,182,212,0.25)",
                  }}
                >
                  Simulation starten →
                </button>
              </div>
            </div>
          )}

          {/* GAME OVER */}
          {gameState === "gameover" && (
            <div
              style={{
                position: "absolute",
                inset: 0,
                background: "rgba(69,10,10,0.88)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                zIndex: 50,
                backdropFilter: "blur(4px)",
                animation: "overlayFade 0.3s ease-out",
              }}
            >
              <div style={{ textAlign: "center", animation: "fadeUp 0.4s ease-out" }}>
                <div style={{ fontSize: "52px", marginBottom: "12px" }}>💀</div>
                <h2 style={{ fontSize: "22px", fontWeight: "bold", color: "#f87171", marginBottom: "8px" }}>
                  NETWORK COMPROMISED
                </h2>
                <p style={{ color: "rgba(148,163,184,0.7)", fontSize: "12px", marginBottom: "6px" }}>
                  Zu viele Angriffe sind durchgekommen.
                </p>
                <p style={{ color: "rgba(100,116,139,0.6)", fontSize: "10px", marginBottom: "20px" }}>
                  Score: {score} · Blockiert: {stats.blocked} · Verpasst: {stats.missed}
                </p>
                <button
                  onClick={() => startGame(0)}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "8px",
                    padding: "12px 28px",
                    background: "rgba(153,27,27,0.8)",
                    border: "1px solid rgba(239,68,68,0.4)",
                    borderRadius: "8px",
                    color: "white",
                    fontFamily: "monospace",
                    fontWeight: "bold",
                    fontSize: "13px",
                    cursor: "pointer",
                  }}
                >
                  <RotateCcw size={14} /> Neustart
                </button>
              </div>
            </div>
          )}

          {/* VICTORY (Szenario abgeschlossen) */}
          {gameState === "victory" && (
            <div
              style={{
                position: "absolute",
                inset: 0,
                background: "rgba(2,6,23,0.92)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                zIndex: 50,
                backdropFilter: "blur(4px)",
                animation: "overlayFade 0.3s ease-out",
              }}
            >
              <div style={{ textAlign: "center", maxWidth: "420px", padding: "0 24px", animation: "fadeUp 0.4s ease-out" }}>
                <div style={{ fontSize: "52px", marginBottom: "12px" }}>🛡️</div>
                <h2 style={{ fontSize: "22px", fontWeight: "bold", color: "#4ade80", marginBottom: "8px" }}>
                  Szenario abgeschlossen!
                </h2>
                <p style={{ color: "rgba(148,163,184,0.7)", fontSize: "12px", marginBottom: "16px" }}>
                  {scenario.name} erfolgreich verteidigt. Score: <strong style={{ color: "#facc15" }}>{score}</strong>
                </p>

                {/* Nächstes Szenario */}
                {scenarioIdx < SCENARIOS.length - 1 && (
                  <div
                    style={{
                      background: "rgba(15,23,42,0.8)",
                      border: "1px solid rgba(51,65,85,0.5)",
                      borderRadius: "10px",
                      padding: "14px",
                      marginBottom: "20px",
                      textAlign: "left",
                    }}
                  >
                    <div style={{ fontSize: "10px", color: "rgba(100,116,139,0.7)", marginBottom: "6px" }}>Nächstes Szenario:</div>
                    <div style={{ fontSize: "13px", fontWeight: "bold", color: "white", marginBottom: "4px" }}>
                      {SCENARIOS[scenarioIdx + 1].name}
                    </div>
                    <div style={{ fontSize: "10px", color: "rgba(148,163,184,0.6)" }}>
                      {SCENARIOS[scenarioIdx + 1].description}
                    </div>
                    <div style={{ marginTop: "8px", fontSize: "10px", color: "rgba(234,179,8,0.8)" }}>
                      💡 Empfehlung: {FILTER_MODULES[SCENARIOS[scenarioIdx + 1].recommendedFilter]?.name}
                    </div>
                  </div>
                )}

                <div style={{ display: "flex", gap: "10px", justifyContent: "center" }}>
                  <button
                    onClick={() => startGame(0)}
                    style={{
                      padding: "10px 20px",
                      background: "rgba(15,23,42,0.8)",
                      border: "1px solid rgba(51,65,85,0.5)",
                      borderRadius: "8px",
                      color: "rgba(148,163,184,0.8)",
                      fontFamily: "monospace",
                      fontSize: "12px",
                      cursor: "pointer",
                    }}
                  >
                    <RotateCcw size={12} style={{ display: "inline", marginRight: "6px" }} />
                    Neustart
                  </button>
                  <button
                    onClick={advanceScenario}
                    style={{
                      display: "inline-flex",
                      alignItems: "center",
                      gap: "6px",
                      padding: "10px 24px",
                      background: "linear-gradient(135deg, #14532d, #166534)",
                      border: "1px solid rgba(74,222,128,0.4)",
                      borderRadius: "8px",
                      color: "white",
                      fontFamily: "monospace",
                      fontWeight: "bold",
                      fontSize: "12px",
                      cursor: "pointer",
                      boxShadow: "0 0 16px rgba(74,222,128,0.2)",
                    }}
                  >
                    Weiter <ChevronRight size={14} />
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* COMPLETE (Alle Szenarien durch) */}
          {gameState === "complete" && (
            <div
              style={{
                position: "absolute",
                inset: 0,
                background: "radial-gradient(ellipse at center, rgba(14,30,60,0.97) 0%, rgba(2,6,23,0.98) 100%)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                zIndex: 50,
                animation: "overlayFade 0.4s ease-out",
              }}
            >
              <div style={{ textAlign: "center", maxWidth: "480px", padding: "0 24px", animation: "fadeUp 0.5s ease-out" }}>
                <div style={{ fontSize: "60px", marginBottom: "16px" }}>🏆</div>
                <h2 style={{ fontSize: "24px", fontWeight: "bold", color: "#facc15", marginBottom: "8px" }}>
                  Alle Szenarien abgeschlossen!
                </h2>
                <p style={{ color: "rgba(148,163,184,0.8)", fontSize: "13px", lineHeight: "1.7", marginBottom: "16px" }}>
                  Du hast alle drei IPv6 First-Hop Security Szenarien erfolgreich bewältigt. Das Netzwerk ist sicher!
                </p>
                <div style={{ color: "#facc15", fontSize: "20px", fontWeight: "bold", marginBottom: "20px" }}>
                  Gesamtscore: {score}
                </div>
                <div
                  style={{
                    background: "rgba(15,23,42,0.8)",
                    border: "1px solid rgba(51,65,85,0.5)",
                    borderRadius: "10px",
                    padding: "16px",
                    marginBottom: "20px",
                    textAlign: "left",
                    fontSize: "11px",
                    color: "rgba(148,163,184,0.7)",
                    lineHeight: "1.8",
                  }}
                >
                  <strong style={{ color: "rgba(148,163,184,0.9)" }}>Gelernte Konzepte:</strong><br />
                  • <strong style={{ color: "#38bdf8" }}>RA-Guard</strong> (RFC 6105) — Schutz vor Rogue-Router-Attacks<br />
                  • <strong style={{ color: "#facc15" }}>DHCPv6-Shield</strong> (RFC 7610) — Schutz vor Address-Exhaustion<br />
                  • <strong style={{ color: "#a78bfa" }}>Neighbor-Check</strong> / SEND (RFC 3971) — Schutz vor NDP-Poisoning
                </div>
                <button
                  onClick={() => startGame(0)}
                  style={{
                    padding: "12px 32px",
                    background: "linear-gradient(135deg, #713f12, #92400e)",
                    border: "1px solid rgba(251,191,36,0.4)",
                    borderRadius: "8px",
                    color: "white",
                    fontFamily: "monospace",
                    fontWeight: "bold",
                    fontSize: "13px",
                    cursor: "pointer",
                    boxShadow: "0 0 20px rgba(251,191,36,0.2)",
                  }}
                >
                  <RotateCcw size={14} style={{ display: "inline", marginRight: "8px" }} />
                  Nochmals spielen
                </button>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Paket-Detail-Modal */}
      {selectedPacket && (
        <PacketModal packet={selectedPacket} onClose={() => setSelectedPacket(null)} />
      )}
    </div>
  );
}
