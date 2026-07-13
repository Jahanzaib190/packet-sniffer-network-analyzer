import queue
import tkinter as tk
from tkinter import ttk, messagebox
import customtkinter as ctk
import os
import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, wrpcap

# Matplotlib integration structures
import matplotlib
matplotlib.use("TkAgg")
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import matplotlib.pyplot as plt

# Import custom core segments modules
from packet_sniffer import PacketSnifferEngine
from visualizer import AdvancedNetworkVisualizer

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class EnterpriseAnalyzerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Enterprise Network Traffic Intel & Analysis Platform")
        self.geometry("1400x850")
        
        # Shared Pipeline Registries
        self.packet_queue = queue.Queue()
        self.captured_packets = []      
        self.structured_data = []      
        
        # Initialization core sub-engines modules
        self.visualizer = AdvancedNetworkVisualizer()
        self.sniffer = PacketSnifferEngine(
            packet_queue=self.packet_queue,
            captured_packets=self.captured_packets,
            structured_data=self.structured_data,
            update_callback=self.update_live_telemetry_cards
        )
        
        self.setup_ui()
        
    def setup_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Sidebar control alignment workspace mapping UI setup
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color="#0F172A")
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        self.logo_icon = ctk.CTkLabel(self.sidebar, text="⚡ 🌐 ⚡", font=ctk.CTkFont(size=28))
        self.logo_icon.pack(pady=(20, 2))
        
        self.logo_title = ctk.CTkLabel(self.sidebar, text="PACKET SNIFFER\n& TRAFFIC ANALYZER", 
                                       font=ctk.CTkFont(size=14, weight="bold", family="Consolas"),
                                       text_color="#00E5FF")
        self.logo_title.pack(pady=(0, 20), padx=10)
        
        self.start_btn = ctk.CTkButton(self.sidebar, text="▶ Start Engine", fg_color="#10B981", hover_color="#059669", font=ctk.CTkFont(weight="bold"), command=self.start_sniffing)
        self.start_btn.pack(pady=10, padx=20, fill="x")
        
        self.stop_btn = ctk.CTkButton(self.sidebar, text="■ Stop Engine", fg_color="#EF4444", hover_color="#DC2626", font=ctk.CTkFont(weight="bold"), command=self.stop_sniffing)
        self.stop_btn.pack(pady=10, padx=20, fill="x")
        self.stop_btn.configure(state="disabled")
        
        self.sep = ctk.CTkLabel(self.sidebar, text="—" * 18, text_color="#334155")
        self.sep.pack(pady=10)
        
        self.btn_mod1 = ctk.CTkButton(self.sidebar, text="Capture Dashboard", anchor="w", fg_color="#1E3A8A", command=lambda: self.show_frame(self.frame_capture))
        self.btn_mod1.pack(pady=6, padx=20, fill="x")
        
        self.btn_mod2 = ctk.CTkButton(self.sidebar, text="Data Reports Center", anchor="w", fg_color="#1E293B", command=self.load_report_module)
        self.btn_mod2.pack(pady=6, padx=20, fill="x")
        
        self.btn_mod3 = ctk.CTkButton(self.sidebar, text="Advanced Analytics", anchor="w", fg_color="#1E293B", command=self.load_graph_module)
        self.btn_mod3.pack(pady=6, padx=20, fill="x")
        
        self.container = ctk.CTkFrame(self, fg_color="transparent")
        self.container.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.container.grid_rowconfigure(0, weight=1)
        self.container.grid_columnconfigure(0, weight=1)
        
        self.frame_capture = ctk.CTkFrame(self.container, fg_color="transparent")
        self.frame_reports = ctk.CTkFrame(self.container, fg_color="transparent")
        self.frame_graphs = ctk.CTkFrame(self.container, fg_color="transparent")
        
        for f in (self.frame_capture, self.frame_reports, self.frame_graphs):
            f.grid(row=0, column=0, sticky="nsew")
            
        self.show_frame(self.frame_capture)
        self.build_capture_module_ui()
        self.build_report_module_ui()
        self.build_graph_module_ui()

    def show_frame(self, target_frame):
        target_frame.tkraise()
        self.btn_mod1.configure(fg_color="#1E3A8A" if target_frame == self.frame_capture else "#1E293B")
        self.btn_mod2.configure(fg_color="#1E3A8A" if target_frame == self.frame_reports else "#1E293B")
        self.btn_mod3.configure(fg_color="#1E3A8A" if target_frame == self.frame_graphs else "#1E293B")

    def build_capture_module_ui(self):
        self.frame_capture.grid_columnconfigure(0, weight=1)
        self.frame_capture.grid_rowconfigure(0, weight=1)
        self.paned = tk.PanedWindow(self.frame_capture, orient=tk.VERTICAL, bg="#0F172A", sashwidth=6)
        self.paned.pack(fill="both", expand=True)
        
        t_frame = ctk.CTkFrame(self.paned, fg_color="#0F172A")
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", background="#1E293B", foreground="white", fieldbackground="#1E293B", rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background="#334155", foreground="white", font=("Segoe UI", 10, "bold"))
        style.map("Treeview", background=[('selected', '#2563EB')])
        
        cols = ("no", "time", "src", "sport", "dst", "dport", "proto", "len")
        self.tree = ttk.Treeview(t_frame, columns=cols, show="headings")
        
        self.tree.heading("no", text="Index")
        self.tree.heading("time", text="Timestamp")
        self.tree.heading("src", text="Source IP")
        self.tree.heading("sport", text="S-Port")
        self.tree.heading("dst", text="Destination IP")
        self.tree.heading("dport", text="D-Port")
        self.tree.heading("proto", text="Protocol")
        self.tree.heading("len", text="Size (B)")
        
        self.tree.column("no", width=50, anchor="center")
        self.tree.column("time", width=100, anchor="center")
        self.tree.column("src", width=160, anchor="w")
        self.tree.column("sport", width=70, anchor="center")
        self.tree.column("dst", width=160, anchor="w")
        self.tree.column("dport", width=70, anchor="center")
        self.tree.column("proto", width=90, anchor="center")
        self.tree.column("len", width=80, anchor="center")
        
        scroll = ctk.CTkScrollbar(t_frame, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_packet_selected)
        
        self.lower_context_frame = ctk.CTkFrame(self.paned, fg_color="#1E293B")
        self.paned.add(t_frame, minsize=350)
        self.paned.add(self.lower_context_frame, minsize=300)
        self.load_zero_selection_dashboard()

    def load_zero_selection_dashboard(self):
        for w in self.lower_context_frame.winfo_children():
            w.destroy()
        lbl = ctk.CTkLabel(self.lower_context_frame, text="📊 Live Telemetry Summary Engine (Select a row to inspect OSI payload layers)", font=ctk.CTkFont(size=13, weight="bold"))
        lbl.pack(anchor="w", padx=15, pady=10)
        
        self.stats_grid = ctk.CTkFrame(self.lower_context_frame, fg_color="transparent")
        self.stats_grid.pack(fill="both", expand=True, padx=15, pady=5)
        self.stats_grid.grid_columnconfigure((0, 1, 2), weight=1)
        self.stats_grid.grid_rowconfigure((0, 1), weight=1)
        
        self.card_total = self.create_metric_card(self.stats_grid, "TOTAL PACKETS", "0", 0, 0)
        self.card_bandwidth = self.create_metric_card(self.stats_grid, "DATA VOL PROCESSED", "0.00 KB", 0, 1)
        self.card_tcp = self.create_metric_card(self.stats_grid, "TCP STREAM FRAMES", "0", 0, 2)
        self.card_udp = self.create_metric_card(self.stats_grid, "UDP METRIC COUNT", "0", 1, 0)
        self.card_icmp = self.create_metric_card(self.stats_grid, "ICMP CTRL CODES", "0", 1, 1)
        self.card_top_talker = self.create_metric_card(self.stats_grid, "PRIMARY TALKER IP", "N/A", 1, 2)

    def create_metric_card(self, parent, title, value, r, c):
        card = ctk.CTkFrame(parent, fg_color="#0F172A", border_width=1, border_color="#334155")
        card.grid(row=r, column=c, padx=8, pady=8, sticky="nsew")
        t_lbl = ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=10, weight="bold"), text_color="gray")
        t_lbl.pack(pady=(12, 2))
        v_lbl = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=18, weight="bold", family="Consolas"))
        v_lbl.pack(pady=(0, 12))
        return v_lbl

    def update_live_telemetry_cards(self):
        if hasattr(self, 'card_total') and self.structured_data:
            df = pd.DataFrame(self.structured_data)
            self.card_total.configure(text=str(len(df)))
            total_bytes = df['Length'].sum()
            if total_bytes > 1024 * 1024:
                self.card_bandwidth.configure(text=f"{total_bytes / (1024*1024):.2f} MB")
            else:
                self.card_bandwidth.configure(text=f"{total_bytes / 1024:.2f} KB")
            self.card_tcp.configure(text=str(len(df[df['Protocol'] == 'TCP'])))
            self.card_udp.configure(text=str(len(df[df['Protocol'] == 'UDP'])))
            self.card_icmp.configure(text=str(len(df[df['Protocol'] == 'ICMP'])))
            if not df.empty:
                self.card_top_talker.configure(text=str(df['Source IP'].mode()[0]))

    def build_report_module_ui(self):
        filter_bar = ctk.CTkFrame(self.frame_reports, height=60, fg_color="#0F172A")
        filter_bar.pack(fill="x", pady=(0,15))
        
        lbl_f = ctk.CTkLabel(filter_bar, text="Filter:", font=ctk.CTkFont(size=12, weight="bold"))
        lbl_f.pack(side="left", padx=(15, 5), pady=10)
        
        self.filter_var = ctk.StringVar(value="ALL")
        self.filter_dropdown = ctk.CTkOptionMenu(filter_bar, width=120, values=["ALL"], variable=self.filter_var, command=lambda x: self.load_report_module())
        self.filter_dropdown.pack(side="left", padx=5, pady=10)
        
        lbl_s = ctk.CTkLabel(filter_bar, text="🔍 Search:", font=ctk.CTkFont(size=12, weight="bold"))
        lbl_s.pack(side="left", padx=(20, 5), pady=10)
        
        self.search_var = ctk.StringVar()
        self.search_bar = ctk.CTkEntry(filter_bar, width=220, placeholder_text="Type IP, Port, or Protocol...", textvariable=self.search_var)
        self.search_bar.pack(side="left", padx=5, pady=10)
        self.search_bar.bind("<KeyRelease>", lambda e: self.load_report_module())
        
        btn_csv = ctk.CTkButton(filter_bar, text="💾 Export CSV", width=100, fg_color="#3B82F6", hover_color="#2563EB", command=self.export_csv)
        btn_csv.pack(side="right", padx=5, pady=10)
        btn_pcap = ctk.CTkButton(filter_bar, text="📦 Export PCAP", width=100, fg_color="#8B5CF6", hover_color="#7C3AED", command=self.export_pcap)
        btn_pcap.pack(side="right", padx=5, pady=10)
        btn_txt = ctk.CTkButton(filter_bar, text="📄 Summary", width=100, fg_color="#10B981", hover_color="#059669", command=self.export_text_report)
        btn_txt.pack(side="right", padx=10, pady=10)
        
        cols = ("idx","time","src","sport","dst","dport","proto","len")
        self.report_tree = ttk.Treeview(self.frame_reports, columns=cols, show="headings")
        
        self.report_tree.heading("idx", text="Index")
        self.report_tree.heading("time", text="Timestamp")
        self.report_tree.heading("src", text="Source IP")
        self.report_tree.heading("sport", text="Src Port")
        self.report_tree.heading("dst", text="Destination IP")
        self.report_tree.heading("dport", text="Dst Port")
        self.report_tree.heading("proto", text="Protocol")
        self.report_tree.heading("len", text="Length")
        
        for col in cols:
            self.report_tree.column(col, anchor="center" if col in ("idx","time","sport","dport","proto","len") else "w")
        self.report_tree.pack(fill="both", expand=True)

    def load_report_module(self):
        self.show_frame(self.frame_reports)
        for r in self.report_tree.get_children():
            self.report_tree.delete(r)
            
        target_filter = self.filter_var.get()
        search_query = self.search_var.get().strip().lower()
        
        for d in self.structured_data:
            display_proto = d['AppProtocol'] if d['AppProtocol'] != "Unknown" else d['Protocol']
            if target_filter != "ALL" and d['AppProtocol'] != target_filter:
                continue
            if search_query:
                match_found = (
                    search_query in str(d['Source IP']).lower() or
                    search_query in str(d['Destination IP']).lower() or
                    search_query in str(d['Source Port']).lower() or
                    search_query in str(d['Destination Port']).lower() or
                    search_query in display_proto.lower() or
                    search_query in str(d['Index']).lower()
                )
                if not match_found: continue
                        
            self.report_tree.insert("", "end", values=(
                d['Index'], d['Time'], d['Source IP'], d['Source Port'], 
                d['Destination IP'], d['Destination Port'], display_proto, d['Length']
            ))

    def build_graph_module_ui(self):
        self.graph_scroll = ctk.CTkScrollableFrame(self.frame_graphs, fg_color="#0F172A")
        self.graph_scroll.pack(fill="both", expand=True)
        self.graph_scroll.grid_columnconfigure((0, 1), weight=1)

    def load_graph_module(self):
        self.show_frame(self.frame_graphs)
        for w in self.graph_scroll.winfo_children(): 
            w.destroy()
            
        if not self.structured_data:
            ctk.CTkLabel(self.graph_scroll, text="⚠ Zero telemetry vectors discovered. Run capture routines before execution analytics.").pack(pady=60)
            return
            
        df = pd.DataFrame(self.structured_data)
        
        # Determine the absolute project root path directory cleanly
        src_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(src_dir)
        figures_dir = os.path.join(root_dir, "figures")
        os.makedirs(figures_dir, exist_ok=True)

        plots_meta = [
            ("Line Chart (Packets / Time)", self.visualizer.draw_line_packets, "packet_volume_timeline.png", 0, 0),
            ("Pie Chart (Protocol Distribution)", self.visualizer.draw_pie_protocols, "protocol_distribution.png", 0, 1),
            ("Horizontal Bar Chart (Top Talkers)", self.visualizer.draw_bar_talkers, "top_ips.png", 1, 0),
            ("Line Chart (Bandwidth Usage Mbps)", self.visualizer.draw_line_bandwidth, "bandwidth_utilization.png", 1, 1),
            ("Bar Chart (Packet Size Distribution)", self.visualizer.draw_bar_sizes, "packet_size_distribution.png", 2, 0)
        ]
        
        for title, draw_func, filename, r, c in plots_meta:
            wrapper = ctk.CTkFrame(self.graph_scroll, fg_color="#1E293B", border_width=1, border_color="#334155")
            wrapper.grid(row=r, column=c, padx=12, pady=12, sticky="nsew")
            
            lbl = ctk.CTkLabel(wrapper, text=f"{title} 🔍 (Click to enlarge)", font=ctk.CTkFont(size=11, weight="bold"))
            lbl.pack(pady=4)
            
            fig, ax = plt.subplots(figsize=(5, 3.2), facecolor="#1E293B")
            fig.patch.set_facecolor('#1E293B')
            ax.set_facecolor('#0F172A')
            
            draw_func(df, ax)
            plt.tight_layout()
            
            # Save the chart directly to the main root figures folder safely
            fig.savefig(os.path.join(figures_dir, filename), bbox_inches='tight')
            
            canvas = FigureCanvasTkAgg(fig, master=wrapper)
            canvas_widget = canvas.get_tk_widget()
            canvas_widget.pack(fill="both", expand=True, padx=8, pady=8)
            canvas_widget.bind("<Button-1>", lambda e, f=draw_func, t=title: self.launch_graph_modal(f, t))

    def launch_graph_modal(self, draw_func, title):
        modal = ctk.CTkToplevel(self)
        modal.title(f"Enlarged Display Analytics Vector — {title}")
        modal.geometry("850x600")
        modal.lift()
        modal.attributes("-topmost", True)
        
        df = pd.DataFrame(self.structured_data)
        fig, ax = plt.subplots(figsize=(8, 5.5), facecolor="#0F172A")
        fig.patch.set_facecolor('#0F172A')
        ax.set_facecolor('#1E293B')
        
        draw_func(df, ax)
        plt.tight_layout()
        
        canvas = FigureCanvasTkAgg(fig, master=modal)
        canvas.get_tk_widget().pack(fill="both", expand=True, padx=20, pady=20)

    def start_sniffing(self):
        self.sniffer.start()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.check_queue()

    def stop_sniffing(self):
        self.sniffer.stop()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def check_queue(self):
        try:
            while True:
                packet = self.packet_queue.get_nowait()
                res = self.sniffer.process_packet(packet)
                if res:
                    idx, time_stamp, src_ip, sport, dst_ip, dport, app_proto, pkt_len = res
                    self.tree.insert("", "end", iid=str(idx-1), values=(idx, time_stamp, src_ip, sport, dst_ip, dport, app_proto, pkt_len))
                    
                    active_protocols = sorted(list(set(d['AppProtocol'] for d in self.structured_data)))
                    self.filter_dropdown.configure(values=["ALL"] + active_protocols)
        except queue.Empty:
            pass
            
        self.update_live_telemetry_cards()
        if self.sniffer.is_sniffing:
            self.after(100, self.check_queue)

    def on_packet_selected(self, event):
        sel = self.tree.selection()
        if not sel: 
            self.load_zero_selection_dashboard()
            return
            
        for w in self.lower_context_frame.winfo_children(): w.destroy()
        lbl = ctk.CTkLabel(self.lower_context_frame, text="🔍 OSI Deep Packet Interrogation Breakdown Tree View", font=ctk.CTkFont(size=13, weight="bold"))
        lbl.pack(anchor="w", padx=15, pady=8)
        
        btn_esc = ctk.CTkButton(self.lower_context_frame, text="⬅ Back to Live Telemetry Dashboard", height=20, width=150, fg_color="#475569", command=self.load_zero_selection_dashboard)
        btn_esc.pack(anchor="w", padx=15, pady=2)
        
        text_area = ctk.CTkTextbox(self.lower_context_frame, font=("Courier New", 12), fg_color="#0F172A", text_color="#A9B7C6")
        text_area.pack(fill="both", expand=True, padx=15, pady=8)
        
        pkt_idx = int(sel[0])
        packet = self.captured_packets[pkt_idx]
        d_meta = self.structured_data[pkt_idx]
        
        layers_info = [
            " [OSI LAYER STRUCTURAL PAYLOAD ENVELOPE ANALYSIS]",
            f"● LAYER 7 (Application) -> Protocol: {d_meta['AppProtocol']}",
            f"● LAYER 4 (Transport)   -> Base Carrier: {d_meta['Protocol']} | Src Port: {d_meta['Source Port']} ➔ Dst Port: {d_meta['Destination Port']}",
            f"● LAYER 3 (Network)     -> Src IP: {packet[IP].src} ➔ Dst IP: {packet[IP].dst} | TTL: {packet[IP].ttl} | Ident: {packet[IP].id}",
            f"● LAYER 2 (Data Link)   -> Src MAC: {packet.src} ➔ Dst MAC: {packet.dst}"
        ]
        if packet.haslayer(TCP):
            layers_info.insert(3, f"  [TCP Flags]: {packet[TCP].flags} | Seq: {packet[TCP].seq} | Ack: {packet[TCP].ack}")
        elif packet.haslayer(UDP):
            layers_info.insert(3, f"  [UDP Size]: {packet[UDP].len} Bytes")
            
        text_area.insert("0.0", "\n\n".join(layers_info))

    def export_csv(self):
        if not self.structured_data: return
        src_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(src_dir)
        target = os.path.join(root_dir, "data", "captured_packets.csv")
        
        df = pd.DataFrame(self.structured_data)
        df.to_csv(target, index=False)
        messagebox.showinfo("Success", f"Data exported onto master root folder: {target}")

    def export_pcap(self):
        if not self.captured_packets: return
        src_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(src_dir)
        target = os.path.join(root_dir, "data", "network_dump.pcap")
        
        wrpcap(target, self.captured_packets)
        messagebox.showinfo("Success", f"PCAP exported onto master root folder: {target}")

    def export_text_report(self):
        if not self.structured_data: return
        src_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(src_dir)
        target = os.path.join(root_dir, "report", "Network_Analysis_Summary.txt")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        
        with open(target, "w") as f:
            f.write("========================================================================\n")
            f.write("             UNIVERSITY ACADEMIC NETWORK ANALYSIS TELEMETRY REPORT       \n")
            f.write("========================================================================\n\n")
            for d in self.structured_data:
                f.write(f"[{d['Time']}] Pkt #{d['Index']} | {d['Source IP']}:{d['Source Port']} -> {d['Destination IP']}:{d['Destination Port']} | Base Protocol: {d['Protocol']} | L7 App Profile: {d['AppProtocol']} | Size: {d['Length']} Bytes\n")
        messagebox.showinfo("Success", f"Report text generated inside master root folder: {target}")

if __name__ == "__main__":
    app = EnterpriseAnalyzerApp()
    app.mainloop()