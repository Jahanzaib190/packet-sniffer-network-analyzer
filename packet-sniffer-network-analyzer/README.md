# Packet Sniffer and Network Traffic Analyzer

### 👥 Assignment Evaluation Profiles
* **[Jahanzaib Khan | 69195]** - Data Science Department, BUITEMS
* **[Muhammad Abdullah Mehdi | 69573]** - Data Science Department, BUITEMS
* **[Soban Kasi | 69235]** - Data Science Department, BUITEMS

---

## 📝 Project Architecture Overview
This application is a functional desktop application designed to evaluate Layer 2 through Layer 7 live socket frames. Operating via a background asynchronous sniffing frame engine, the system captures network card traffic in promiscuous mode, maps patterns against comprehensive application protocols, measures session timelines, and runs real-time auto-logging features to an explicit local storage architecture.

## 📁 Repository Blueprint Layout
* **`src/`**: Contains modular program divisions split into dedicated packet filtering, graphing analytics, and UI window layers.
* **`data/`**: Holds long-term tracking registers (`captured_packets.csv`) logging execution history dynamically across reboots.
* **`figures/`**: Stores visual outputs containing generated layout graphs for off-line research reporting.
* **`report/` & `screenshots/`**: Dedicated areas to drop your evaluation screenshots and your final academic report document.

## 🛠️ Framework Dependencies
* **Core Capture Hook:** Scapy Network Binding Sockets
* **UI Interface Matrix:** CustomTkinter Graphic Engine Wrapper
* **Data Processing Units:** Pandas Structures & Matplotlib Canvas Renderers

## 🏃 Project Execution Instructions
Since the application captures live sockets at the network interface layer, **administrative privileges are required**:

```bash
# 1. Install required framework elements
pip install -r requirements.txt

# 2. Navigate to source directory
cd src

# 3. Launch application (Run Terminal or VS Code as Administrator)
python analyzer.py