"""Quarantine Tab - Tab cách ly"""
import tkinter as tk
from tkinter import ttk, messagebox
from .base_tab import BaseTab
from ...styles import FONTS
from ....utils.lang import MSG, RESULTS
from typing import Callable, Optional


class QuarantineTab(BaseTab):
    TAB_NAME = "Cách ly"
    TAB_ICON = "🔒"
    
    def __init__(self, parent, quarantine_manager=None, **kwargs):
        self.quarantine_manager = quarantine_manager
        super().__init__(parent, **kwargs)
    
    def _create_widgets(self):
        """Create quarantine widgets / Tạo widget cách ly"""
        # Controls
        control_frame = ttk.Frame(self)
        control_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(control_frame, text=MSG["quarantine_title"],
                  font=FONTS["heading"]).pack(side='left')
        
        # Buttons
        btn_frame = ttk.Frame(self)
        btn_frame.pack(fill='x', padx=5, pady=5)
        
        ttk.Button(btn_frame, text=MSG["refresh"],
                   command=self.refresh).pack(side='left', padx=2)
        ttk.Button(btn_frame, text=MSG["restore"],
                   command=self._restore_selected).pack(side='left', padx=2)
        ttk.Button(btn_frame, text=MSG["delete"],
                   command=self._delete_selected).pack(side='left', padx=2)
        
        # Treeview
        list_frame = ttk.Frame(self)
        list_frame.pack(fill='both', expand=True, padx=5, pady=5)
        
        columns = ('file', 'original_path', 'date', 'threat')
        self.tree = ttk.Treeview(list_frame, columns=columns, show='headings')
        self.tree.heading('file', text=RESULTS["file_col"])
        self.tree.heading('original_path', text=RESULTS["original_path_col"])
        self.tree.heading('date', text=RESULTS["date_col"])
        self.tree.heading('threat', text=RESULTS["threat_col"])
        
        scrollbar = ttk.Scrollbar(list_frame, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        
        self.tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
    
    def refresh(self):
        """Refresh quarantine list / Làm mới danh sách cách ly"""
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        if self.quarantine_manager:
            files = self.quarantine_manager.list_files()
            for f in files:
                if f.get("exists"):
                    q_path = f.get("quarantine_path", "")
                    filename = q_path.split("\\")[-1] if q_path else "Không xác định"
                    self.tree.insert('', 'end', values=(
                        filename,
                        f.get("original_path", ""),
                        f.get("timestamp", ""),
                        str(f.get("threat_info", {}).get("name", "Không xác định"))
                    ))
    
    def _restore_selected(self):
        """Restore selected file / Khôi phục file đã chọn"""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Cảnh báo", MSG["select_file_restore"])
            return
        
        item = self.tree.item(selected[0])
        filename = item['values'][0]
        
        if messagebox.askyesno("Xác nhận", MSG["confirm_restore"].format(filename=filename)):
            if self.quarantine_manager:
                result = self.quarantine_manager.restore(filename)
                if result.get("success"):
                    messagebox.showinfo("Thành công", MSG["restore_success"])
                    self.refresh()
                else:
                    messagebox.showerror("Lỗi", result.get("error"))
    
    def _delete_selected(self):
        """Delete selected file permanently / Xóa vĩnh viễn file đã chọn"""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Cảnh báo", MSG["select_file_delete"])
            return
        
        item = self.tree.item(selected[0])
        filename = item['values'][0]
        
        if messagebox.askyesno("Xác nhận", MSG["confirm_delete"].format(filename=filename)):
            if self.quarantine_manager:
                result = self.quarantine_manager.delete(filename)
                if result.get("success"):
                    messagebox.showinfo("Thành công", MSG["delete_success"])
                    self.refresh()
                else:
                    messagebox.showerror("Lỗi", result.get("error"))
