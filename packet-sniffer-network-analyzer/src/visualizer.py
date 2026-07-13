import pandas as pd
import matplotlib.pyplot as plt
import os

class AdvancedNetworkVisualizer:
    def __init__(self):
        plt.style.use('dark_background')

    def draw_line_packets(self, df, ax):
        if df.empty: return
        df['Time_Parsed'] = pd.to_datetime(df['Time'], format="%H:%M:%S")
        start_time = df['Time_Parsed'].min()
        df['Elapsed_Seconds'] = (df['Time_Parsed'] - start_time).dt.total_seconds().astype(int)
        counts = df['Elapsed_Seconds'].value_counts().sort_index()
        
        ax.plot(counts.index, counts.values, color='#00E5FF', marker='o', linewidth=2, markersize=3)
        ax.set_title("Total Packet Volume Over Entire Session", color='#00E5FF', fontsize=10)
        ax.set_xlabel("Session Timeline (Seconds from Start)", color="gray", fontsize=8)
        ax.set_ylabel("Packets Count", color="gray", fontsize=8)
        ax.xaxis.set_major_locator(plt.MaxNLocator(5))
        ax.grid(True, linestyle='--', alpha=0.2, color='#334155')

    def draw_pie_protocols(self, df, ax, save_path=None):
        if df.empty: return
        protos = df['AppProtocol'].fillna("Raw Data Stream").copy()
        raw_streams = protos[protos == "Raw Data Stream"]
        explicit_apps = protos[protos != "Raw Data Stream"]
        
        app_counts = explicit_apps.value_counts()
        raw_count = len(raw_streams)
        
        final_counts = {}
        other_sum = raw_count
        sorted_apps = app_counts.sort_values(ascending=False)
        
        for i, (proto, val) in enumerate(sorted_apps.items()):
            if i < 9: final_counts[proto] = val
            else: other_sum += val
                
        if other_sum > 0:
            final_counts["Other"] = final_counts.get("Other", 0) + other_sum
            
        final_series = pd.Series(final_counts)
        colors = ['#00E5FF', '#10B981', '#8B5CF6', '#F59E0B', '#EF4444', '#EC4899', '#3B82F6', '#14B8A6', '#F43F5E', '#64748B']
        
        wedges, texts, autotexts = ax.pie(
            final_series.values, labels=final_series.index, autopct='%1.1f%%',
            startangle=140, colors=colors[:len(final_series)],
            textprops=dict(color="white", fontsize=8),
            wedgeprops=dict(edgecolor='#1E293B', linewidth=1)
        )
        for autotext in autotexts:
            autotext.set_color('#0F172A')
            autotext.set_weight('bold')
            autotext.set_fontsize(8)
            
        ax.set_title("Application Layer Distribution", color='#00E5FF', fontsize=11, weight="bold")
        
        if save_path:
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            plt.savefig(save_path, bbox_inches='tight')

    def draw_bar_talkers(self, df, ax, save_path=None):
        if df.empty: return
        talkers = df['Source IP'].value_counts().head(5)
        ax.barh(talkers.index, talkers.values, color='#9D4EDD', edgecolor='#00E5FF', height=0.5)
        ax.set_title("Top 5 Endpoints Sources", color='#9D4EDD', fontsize=10)
        ax.invert_yaxis()
        ax.tick_params(axis='both', which='major', labelsize=8)
        
        if save_path:
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            plt.savefig(save_path, bbox_inches='tight')

    def draw_line_bandwidth(self, df, ax):
        if df.empty: return
        df['Time_Parsed'] = pd.to_datetime(df['Time'], format="%H:%M:%S")
        start_time = df['Time_Parsed'].min()
        df['Elapsed_Seconds'] = (df['Time_Parsed'] - start_time).dt.total_seconds().astype(int)
        
        bytes_timeline = df.groupby('Elapsed_Seconds')['Length'].sum()
        mbps_timeline = (bytes_timeline * 8) / (1024 * 1024)
        
        ax.plot(mbps_timeline.index, mbps_timeline.values, color='#10B981', linewidth=2)
        ax.set_title("Bandwidth Utilization History (Mbps)", color='#10B981', fontsize=10)
        ax.set_xlabel("Session Timeline (Seconds from Start)", color="gray", fontsize=8)
        ax.set_ylabel("Data Speed (Mbps)", color="gray", fontsize=8)
        ax.xaxis.set_major_locator(plt.MaxNLocator(5))
        ax.grid(True, linestyle='--', alpha=0.2, color='#334155')

    def draw_bar_sizes(self, df, ax):
        if df.empty: return
        bins = [0, 64, 512, 1024, 1500]
        labels = ['<64B', '64-512B', '512-1024B', '1024-1500B']
        df['size_bucket'] = pd.cut(df['Length'], bins=bins, labels=labels)
        counts = df['size_bucket'].value_counts().reindex(labels, fill_value=0)
        
        ax.bar(counts.index, counts.values, color='#FF5A5F', edgecolor='white', width=0.4)
        ax.set_title("Packet Size Spread Distribution", color='#FF5A5F', fontsize=10)
        ax.tick_params(axis='both', which='major', labelsize=8)