# IPv6 First-Hop Security Simulation Game

**IPv6 Security Game** ist ein interaktives Lernwerkzeug, das speziell für IT-Auszubildende (z. B. Fachinformatiker für Systemintegration) entwickelt wurde. Im Gegensatz zu klassischen Quiz-Apps setzt dieses Projekt auf eine Echtzeit-Simulation, in der Netzwerkpakete klassifiziert und gefiltert werden müssen, um ein Netzwerk gegen Angriffe abzusichern.

---

## 🎮 Spielkonzept

Das Ziel des Spiels ist es, ein lokales Netzwerk (First-Hop) vor bösartigen Paketen zu schützen. Pakete bewegen sich über den Bildschirm und müssen vom Spieler basierend auf ihrem Typ und ihrer Herkunft entweder blockiert (**BLOCK**) oder durchgelassen (**PASS**) werden.

* **Echtzeit-Action:** Die Simulation nutzt `requestAnimationFrame` für flüssige Bewegungen.
* **Interaktives Filtering:** Lerne, wie Security-Mechanismen wie RA-Guard oder DHCPv6-Shield auf Layer 2 Pakete bewerten.
* **Feedback-Schleife:** Falsche Entscheidungen führen zu "Health"-Verlust, während richtige Filterungen den Score erhöhen.

---

## 🛡️ Lerninhalte (Security-Konzepte)

Das Spiel vermittelt spielerisch die Funktionsweise wichtiger IPv6-Sicherheitsstandards:

* **RA-Guard (RFC 6105):** Schutz vor unautorisierten Router Advertisements (Rogue RAs).
* **DHCPv6-Shield (RFC 7610):** Absicherung gegen bösartige DHCPv6-Server-Antworten.
* **Neighbor-Check / SEND (RFC 3971):** Grundlagen der Absicherung des Neighbor Discovery Protocols (NDP) gegen Poisoning.

---

## 🛠 Tech Stack

* **Framework:** [React.js](https://reactjs.org/) (Hooks & Refs-basiertes Game-Loop-Management)
* **Styling:** [Tailwind CSS](https://tailwindcss.com/)
* **Icons:** [Lucide-React](https://lucide.dev/)
* **Performance:** Optimierte Rendering-Logik durch Trennung von Game-State (Refs) und UI-State (React State).

---

## 💻 Installation & Integration

1.  **Voraussetzungen:**
    Installiere die benötigten Icon-Bibliotheken:
    ```bash
    npm install lucide-react
    ```

2.  **Einbindung:**
    Kopiere den Code in eine Datei namens `IPv6SecurityGame.jsx` und binde sie in deine App ein:
    ```jsx
    import IPv6SecurityGame from './components/IPv6SecurityGame';

    function App() {
      return (
        <div className="min-h-screen bg-black">
          <IPv6SecurityGame />
        </div>
      );
    }
    ```

---

## 🎯 Zielgruppe

Dieses Tool ist ideal für den Einsatz im **Unterricht oder in Workshops** geeignet, um die oft trockene Theorie der IPv6-Header und First-Hop-Sicherheit lebendig zu gestalten. Es schließt die Lücke zwischen dem Lesen eines RFCs und der praktischen Anwendung von Filter-Regeln.

---

> **Entwickler-Hinweis:** Das Spiel ist so konzipiert, dass es ohne externe Assets auskommt – alle Icons und Grafiken basieren auf SVGs und CSS-Styles, was die Integration extrem einfach macht.
