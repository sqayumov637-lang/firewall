import tkinter as tk
from tkinter import scrolledtext, messagebox
import threading
from scapy.all import sniff, IP, TCP
import time
import os

class IDSApp:
    def __init__(self, root):
        self.root = root
        self.root.title("IDS/IPS Monitoring & Protection System")
        self.root.geometry("1000x700")
        self.root.configure(bg="#2c3e50")

        self.start_time = None
        self.packet_count = 0
        self.is_monitoring = False
        self.blocked_ips = set()

        self.create_widgets()

    def create_widgets(self):
        # --- Statistika ---
        stats_frame = tk.Frame(self.root, bg="#2c3e50")
        stats_frame.pack(pady=10)
        
        self.lbl_vagt = tk.Label(stats_frame, text="Vaqt: 0 s", fg="white", bg="#2c3e50", font=("Arial", 10, "bold"))
        self.lbl_vagt.pack(side=tk.LEFT, padx=30)
        
        self.lbl_pcount = tk.Label(stats_frame, text="Paketlar: 0", fg="white", bg="#2c3e50", font=("Arial", 10, "bold"))
        self.lbl_pcount.pack(side=tk.LEFT, padx=30)

        # --- Manual Boshqaruv (Bloklash va Ochish) ---
        manual_frame = tk.LabelFrame(self.root, text="Qo'lda boshqarish (Manual Control)", fg="white", bg="#2c3e50", padx=10, pady=10)
        manual_frame.pack(fill="x", padx=15, pady=5)

        tk.Label(manual_frame, text="IP Manzil:", fg="white", bg="#2c3e50").pack(side=tk.LEFT, padx=5)
        self.ent_manual_ip = tk.Entry(manual_frame, width=20, font=("Consolas", 11))
        self.ent_manual_ip.pack(side=tk.LEFT, padx=5)

        self.btn_manual_block = tk.Button(manual_frame, text="BLOKLASH", bg="#e74c3c", fg="white", width=12, command=self.block_manual)
        self.btn_manual_block.pack(side=tk.LEFT, padx=5)

        self.btn_manual_unblock = tk.Button(manual_frame, text="OCHISH", bg="#3498db", fg="white", width=12, command=self.unblock_manual)
        self.btn_manual_unblock.pack(side=tk.LEFT, padx=5)

        # --- Asosiy Panellar ---
        main_frame = tk.Frame(self.root, bg="#2c3e50")
        main_frame.pack(expand=True, fill="both", padx=10)

        # 1. Barcha IP
        f1 = tk.Frame(main_frame, bg="#2c3e50")
        f1.pack(side=tk.LEFT, expand=True, fill="both", padx=5)
        tk.Label(f1, text="Barcha IP", fg="#3498db", bg="#2c3e50", font=("Arial", 10, "bold")).pack()
        self.list_all = scrolledtext.ScrolledText(f1, font=("Consolas", 9))
        self.list_all.pack(expand=True, fill="both")

        # 2. Shubhali IP
        f2 = tk.Frame(main_frame, bg="#2c3e50")
        f2.pack(side=tk.LEFT, expand=True, fill="both", padx=5)
        tk.Label(f2, text="Shubhali", fg="#e67e22", bg="#2c3e50", font=("Arial", 10, "bold")).pack()
        self.list_shubhali = scrolledtext.ScrolledText(f2, font=("Consolas", 9))
        self.list_shubhali.pack(expand=True, fill="both")
        self.btn_block = tk.Button(f2, text="TANLANGANNI BLOKLASH", bg="#d35400", fg="white", command=self.block_selected)
        self.btn_block.pack(fill="x", pady=2)

        # 3. Bloklanganlar
        f3 = tk.Frame(main_frame, bg="#2c3e50")
        f3.pack(side=tk.LEFT, expand=True, fill="both", padx=5)
        tk.Label(f3, text="Bloklanganlar", fg="#c0392b", bg="#2c3e50", font=("Arial", 10, "bold")).pack()
        self.list_blok = scrolledtext.ScrolledText(f3, font=("Consolas", 9))
        self.list_blok.pack(expand=True, fill="both")
        self.btn_unblock = tk.Button(f3, text="TANLANGANNI OCHISH", bg="#27ae60", fg="white", command=self.unblock_selected)
        self.btn_unblock.pack(fill="x", pady=2)

        # --- Pastki boshqaruv ---
        control = tk.Frame(self.root, bg="#2c3e50")
        control.pack(pady=20)
        self.btn_start = tk.Button(control, text="START", command=self.start_thread, bg="#2ecc71", fg="white", width=15)
        self.btn_start.pack(side=tk.LEFT, padx=10)
        self.btn_stop = tk.Button(control, text="STOP", command=self.stop_monitoring, bg="#95a5a6", fg="white", state=tk.DISABLED, width=15)
        self.btn_stop.pack(side=tk.LEFT, padx=10)

    # --- Yadro Funksiyalar (iptables bilan ishlash) ---
    def block_ip_core(self, ip):
        if ip and ip not in self.blocked_ips:
            os.system(f"sudo iptables -A INPUT -s {ip} -j DROP")
            self.blocked_ips.add(ip)
            self.update_blocked_list_ui()
            return True
        return False

    def unblock_ip_core(self, ip):
        if ip in self.blocked_ips:
            os.system(f"sudo iptables -D INPUT -s {ip} -j DROP")
            self.blocked_ips.remove(ip)
            self.update_blocked_list_ui()
            return True
        return False

    def update_blocked_list_ui(self):
        """Bloklanganlar ro'yxatini yangilash"""
        self.list_blok.delete("1.0", tk.END)
        for ip in sorted(self.blocked_ips):
            self.list_blok.insert(tk.END, f"{ip}\n")

    # --- Tugmalar uchun funksiyalar ---
    def block_manual(self):
        ip = self.ent_manual_ip.get().strip()
        if self.block_ip_core(ip):
            messagebox.showinfo("Muvaffaqiyat", f"{ip} bloklandi.")
            self.ent_manual_ip.delete(0, tk.END)
        else:
            messagebox.showwarning("Xato", "IP kiritilmadi yoki allaqachon bloklangan.")

    def unblock_manual(self):
        ip = self.ent_manual_ip.get().strip()
        if self.unblock_ip_core(ip):
            messagebox.showinfo("Muvaffaqiyat", f"{ip} blokdan ochildi.")
            self.ent_manual_ip.delete(0, tk.END)
        else:
            messagebox.showwarning("Xato", "Bu IP bloklanganlar ro'yxatida yo'q.")

    def block_selected(self):
        try:
            line = self.list_shubhali.get(tk.SEL_FIRST, tk.SEL_LAST).strip()
            if self.block_ip_core(line):
                messagebox.showinfo("IPS", f"{line} bloklandi.")
        except tk.TclError:
            messagebox.showwarning("Xato", "Shubhali bo'limidan IPni belgilang!")

    def unblock_selected(self):
        try:
            line = self.list_blok.get(tk.SEL_FIRST, tk.SEL_LAST).strip()
            if self.unblock_ip_core(line):
                messagebox.showinfo("IPS", f"{line} ochildi.")
        except tk.TclError:
            messagebox.showwarning("Xato", "Bloklanganlar bo'limidan IPni belgilang!")

    # --- Monitoring mantiqi ---
    def update_ui(self, src, size):
        self.list_all.insert(tk.END, f"{src} ({size}b)\n")
        self.list_all.see(tk.END)
        self.lbl_pcount.config(text=f"Paketlar: {self.packet_count}")
        if self.start_time:
            self.lbl_vagt.config(text=f"Vaqt: {int(time.time() - self.start_time)} s")

    def packet_callback(self, pkt):
        if not self.is_monitoring: return
        if pkt.haslayer(IP):
            src = pkt[IP].src
            size = len(pkt)
            self.packet_count += 1
            self.root.after(0, self.update_ui, src, size)
            if size > 1300 or (pkt.haslayer(TCP) and pkt[TCP].flags == "S"):
                self.root.after(0, lambda: self.list_shubhali.insert(tk.END, f"{src}\n"))

    def start_monitoring(self):
        self.start_time = time.time()
        sniff(prn=self.packet_callback, store=0, stop_filter=lambda x: not self.is_monitoring)

    def start_thread(self):
        self.is_monitoring = True
        self.btn_start.config(state=tk.DISABLED, bg="#95a5a6")
        self.btn_stop.config(state=tk.NORMAL, bg="#e74c3c")
        t = threading.Thread(target=self.start_monitoring, daemon=True)
        t.start()

    def stop_monitoring(self):
        self.is_monitoring = False
        self.btn_start.config(state=tk.NORMAL, bg="#2ecc71")
        self.btn_stop.config(state=tk.DISABLED, bg="#95a5a6")

if __name__ == "__main__":
    root = tk.Tk()
    app = IDSApp(root)
    root.mainloop()

