"""Agent Cleaner R8 — native Vietnamese Tkinter, advisory only."""
from pathlib import Path
from release_version import APP_TITLE, RELEASE
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from gui_model import (APP_LABELS, MODE_LABELS, PAGE_SIZE, Job, observe,
                       display_row, detail_text, filtered_indices)

BG="#F2F5F9"; INK="#17263B"; MUTED="#53677E"; ACCENT="#006B69"
CARD="#FFFFFF"; LINE="#D8E2EA"; WARN="#936019"
SCENARIOS={"Trước cách ly":"before-quarantine-rename","Sau cách ly":"after-quarantine-rename","Trước khôi phục":"before-restore-rename","Sau khôi phục":"after-restore-rename"}
FILTERS={"Tất cả":"all","Chỉ xem xét":"review","Giữ nguyên / đã lưu":"keep","Không rõ":"unknown"}
MODE_COPY={
 "scan":("Quét dữ liệu tạm của agent","Chọn đúng thư mục ứng dụng. Chỉ đọc metadata, không mở nội dung tệp.",
         "Quét metadata","Chọn thư mục ứng dụng"),
 "retention":("Xem trước lưu giữ hội thoại","Chọn metadata JSON đã chuẩn bị, không chọn cơ sở dữ liệu hoặc log hội thoại.",
              "Xem trước","Chọn metadata JSON"),
 "git":("Kiểm tra Git worktree","Chọn repo chính. Không đọc worktree bên ngoài, không sửa Git, không gọi mạng.",
        "Kiểm tra Git","Chọn repo chính"),
 "native":("Kiểm chứng metadata Windows","Quét tối đa 1.000 mục, đối chiếu tối đa 100 handle metadata; không đọc nội dung hoặc thử khóa trên tệp thật.",
           "Kiểm chứng","Chọn thư mục ứng dụng"),
 "fixture":("Thực hành cách ly / khôi phục","Tạo một mẫu tổng hợp tại TEMP. Không có đường dẫn tùy chọn, không xóa.","Xem trước mẫu",""),
 "recovery":("Thực hành phục hồi sau gián đoạn","Chỉ mô phỏng gián đoạn worker do ứng dụng tạo. Không thử trên dữ liệu thật.","Xem trước mẫu","")
}

class AgentCleanerUI:
    def __init__(self, window):
        self.window=window
        self.mode="scan";self.generation=0;self.job=None;self.result=None
        self.page=0;self.indices=[];self.row_map={};self.closing=False
        self.path_var=tk.StringVar(window);self.app_var=tk.StringVar(window,value="Codex")
        self.days_var=tk.StringVar(window,value="60");self.limit_var=tk.StringVar(window,value="10000")
        self.scenario_var=tk.StringVar(window,value="Sau cách ly")
        self.filter_var=tk.StringVar(window,value="Tất cả");self.query_var=tk.StringVar(window)
        self.heading=tk.StringVar(window);self.hint=tk.StringVar(window)
        self.status=tk.StringVar(window,value="Chưa khảo sát. Không có dữ liệu nào bị thay đổi.")
        self.scope_text=tk.StringVar(window,value="Chưa có kết quả.")
        self.page_text=tk.StringVar(window,value="0 mục")
        self.title_vars=[tk.StringVar(window,value="—") for _ in range(4)]
        self.metric_vars=[tk.StringVar(window,value="—") for _ in range(4)]
        self._build()
        self.select_mode("scan",initial=True)
        self._set_detail("Chọn một hàng để xem lý do và bằng chứng chi tiết.")
        for v in (self.path_var,self.app_var,self.days_var,self.limit_var,self.scenario_var):
            v.trace_add("write",self._input_changed)
        self.filter_var.trace_add("write",self._filter_changed)
        self.query_var.trace_add("write",self._filter_changed)
        window.protocol("WM_DELETE_WINDOW",self.close)

    def _build(self):
        w=self.window
        w.title(f"{APP_TITLE} — Khảo sát an toàn")
        w.geometry("1180x760");w.minsize(1000,680);w.configure(bg=BG)
        w.option_add("*Font","{Segoe UI} 10")
        style=ttk.Style(w)
        try:style.theme_use("clam")
        except tk.TclError:pass
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=INK,font=("Segoe UI",10))
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("TButton",padding=(10,5),font=("Segoe UI",10),background=CARD,foreground=INK,bordercolor=LINE)
        style.map("TButton",background=[("active","#E0EEED")],foreground=[("disabled","#82909A")])
        style.configure("Action.TButton",background=ACCENT,foreground="white",font=("Segoe UI",10,"bold"),bordercolor=ACCENT)
        style.map("Action.TButton",background=[("disabled","#BDD1D1"),("active","#005856")],foreground=[("disabled","#536B70"),("active","white")])
        style.configure("Side.TButton",padding=(10,9),anchor="w",background="#E8EFF1",bordercolor="#E8EFF1",foreground=INK)
        style.map("Side.TButton",background=[("active","#D4E9E7")])
        style.configure("Selected.Side.TButton",padding=(10,9),anchor="w",background="#C9E7E4",bordercolor="#C9E7E4",foreground="#075752",font=("Segoe UI",10,"bold"))
        style.map("Selected.Side.TButton",foreground=[("disabled","#075752")],background=[("disabled","#C9E7E4")])
        style.configure("TEntry",padding=5,fieldbackground=CARD)
        style.configure("TCombobox",padding=4,fieldbackground=CARD)
        style.configure("Treeview",background=CARD,fieldbackground=CARD,foreground=INK,rowheight=32,font=("Segoe UI",10))
        style.configure("Treeview.Heading",background="#E2ECEE",foreground=INK,font=("Segoe UI",9,"bold"),padding=6)
        style.map("Treeview",background=[("selected","#C6E3E1")],foreground=[("selected","#0A4744")])
        shell=tk.Frame(w,bg=BG);shell.pack(fill="both",expand=True)
        shell.grid_columnconfigure(1,weight=1);shell.grid_rowconfigure(0,weight=1)
        side=tk.Frame(shell,bg="#E8EFF1",padx=12,pady=16,width=206)
        side.grid(row=0,column=0,sticky="ns");side.grid_propagate(False)
        side.columnconfigure(0,weight=1);side.rowconfigure(15,weight=1)
        self.sidebar=side
        tk.Label(side,text="AC",bg=ACCENT,fg="white",padx=12,pady=7,font=("Segoe UI",16,"bold")).grid(row=0,column=0,sticky="w")
        tk.Label(side,text="Agent Cleaner",bg="#E8EFF1",fg=INK,font=("Segoe UI",15,"bold")).grid(row=1,column=0,sticky="w",pady=(8,1))
        tk.Label(side,text=f"{RELEASE}  ·  LOCAL",bg="#E8EFF1",fg=MUTED,font=("Segoe UI",9)).grid(row=2,column=0,sticky="w")
        tk.Frame(side,bg=LINE,height=1).grid(row=3,column=0,sticky="ew",pady=13)
        tk.Label(side,text="KHẢO SÁT",bg="#E8EFF1",fg=MUTED,font=("Segoe UI",9,"bold")).grid(row=4,column=0,sticky="w",pady=(0,5))
        self.mode_buttons={}
        for i,(mode,label) in enumerate(MODE_LABELS.items()):
            b=ttk.Button(side,text=label,style="Side.TButton",command=lambda m=mode:self.select_mode(m))
            b.grid(row=5+i,column=0,sticky="ew",pady=2);self.mode_buttons[mode]=b
        tk.Label(side,text="Không xóa dữ liệu",bg="#E8EFF1",fg="#075752",font=("Segoe UI",10,"bold"),wraplength=174,justify="left").grid(row=16,column=0,sticky="w")
        tk.Label(side,text="Phân tích cục bộ • chỉ đọc.\nLab chỉ dùng dữ liệu tự tạo.",bg="#E8EFF1",fg=MUTED,wraplength=174,justify="left",font=("Segoe UI",9)).grid(row=17,column=0,sticky="w",pady=(5,0))
        body=ttk.Frame(shell,padding=(16,12,16,10));body.grid(row=0,column=1,sticky="nsew")
        self.body=body;body.columnconfigure(0,weight=1);body.rowconfigure(6,weight=1,minsize=105)
        top=ttk.Frame(body);top.grid(row=0,column=0,sticky="ew");top.columnconfigure(0,weight=1)
        ttk.Label(top,text="KHẢO SÁT AN TOÀN",style="Muted.TLabel",font=("Segoe UI",9,"bold")).grid(row=0,column=0,sticky="w")
        ttk.Label(top,text="Không cần AI / API",style="Muted.TLabel").grid(row=0,column=1,sticky="e")
        ttk.Label(top,textvariable=self.heading,font=("Segoe UI",19,"bold")).grid(row=1,column=0,columnspan=2,sticky="w",pady=(1,1))
        self.hint_label=ttk.Label(top,textvariable=self.hint,style="Muted.TLabel",wraplength=780)
        self.hint_label.grid(row=2,column=0,columnspan=2,sticky="ew")
        form=tk.Frame(body,bg=CARD,padx=12,pady=9,highlightthickness=1,highlightbackground=LINE)
        form.grid(row=1,column=0,sticky="ew",pady=(10,7));form.columnconfigure(1,weight=1)
        self.form=form
        self.app_label=tk.Label(form,text="Ứng dụng",bg=CARD,fg=MUTED,font=("Segoe UI",9,"bold"))
        self.app_label.grid(row=0,column=0,sticky="w")
        self.app_combo=ttk.Combobox(form,textvariable=self.app_var,values=list(APP_LABELS.values()),state="readonly",width=16);self.app_combo.grid(row=1,column=0,sticky="w",padx=(0,10))
        self.path_label=tk.Label(form,text="Phạm vi đã chọn",bg=CARD,fg=MUTED,font=("Segoe UI",9,"bold"));self.path_label.grid(row=0,column=1,sticky="w")
        self.path_entry=ttk.Entry(form,textvariable=self.path_var);self.path_entry.grid(row=1,column=1,sticky="ew",padx=(0,7))
        self.browse_btn=ttk.Button(form,text="Chọn…",command=self.browse);self.browse_btn.grid(row=1,column=2,sticky="ew",padx=(0,7))
        self.start_btn=ttk.Button(form,text="Quét metadata",style="Action.TButton",command=self.start);self.start_btn.grid(row=1,column=3,sticky="ew")
        self.options=ttk.Frame(form,style="TFrame");style.configure("White.TFrame",background=CARD);self.options.configure(style="White.TFrame");self.options.grid(row=2,column=0,columnspan=2,sticky="ew",pady=(7,0))
        self.days_label=tk.Label(self.options,text="Ngưỡng ngày",bg=CARD,fg=MUTED);self.days_label.grid(row=0,column=0,sticky="w",padx=(0,7))
        self.days_combo=ttk.Combobox(self.options,textvariable=self.days_var,values=("30","60","90"),state="readonly",width=7);self.days_combo.grid(row=0,column=1,sticky="w")
        self.limit_label=tk.Label(self.options,text="Giới hạn mục",bg=CARD,fg=MUTED);self.limit_label.grid(row=0,column=0,sticky="w",padx=(0,7))
        self.limit_combo=ttk.Combobox(self.options,textvariable=self.limit_var,values=("1000","5000","10000"),state="readonly",width=9);self.limit_combo.grid(row=0,column=1,sticky="w")
        self.scenario_label=tk.Label(self.options,text="Mốc mô phỏng",bg=CARD,fg=MUTED);self.scenario_label.grid(row=0,column=0,sticky="w",padx=(0,7))
        self.scenario_combo=ttk.Combobox(self.options,textvariable=self.scenario_var,values=list(SCENARIOS),state="readonly",width=34);self.scenario_combo.grid(row=0,column=1,sticky="w")
        self.demo_btn=ttk.Button(form,text="Demo mẫu",command=lambda:self.start(demo=True));self.demo_btn.grid(row=2,column=3,sticky="e",pady=(7,0))
        self.cancel_btn=ttk.Button(form,text="Dừng",command=self.cancel,state="disabled");self.cancel_btn.grid(row=2,column=2,sticky="e",padx=(0,7),pady=(7,0))
        metrics=tk.Frame(body,bg=CARD,highlightbackground=LINE,highlightthickness=1);metrics.grid(row=2,column=0,sticky="ew",pady=(0,7))
        for i in range(4):
            metrics.columnconfigure(i,weight=1,uniform="metric")
            box=tk.Frame(metrics,bg=CARD,padx=9,pady=6);box.grid(row=0,column=i,sticky="nsew")
            if i:tk.Frame(box,bg=LINE,width=1).place(x=0,y=3,relheight=.8)
            value=tk.Label(box,textvariable=self.metric_vars[i],bg=CARD,fg=ACCENT if i==3 else INK,font=("Segoe UI",15,"bold"),anchor="w");value.pack(fill="x")
            label=tk.Label(box,textvariable=self.title_vars[i],bg=CARD,fg=MUTED,font=("Segoe UI",9),anchor="w",justify="left",wraplength=175);label.pack(fill="x")
            box.bind("<Configure>",lambda e,l=label:l.configure(wraplength=max(90,e.width-18)))
        self.scope_label=ttk.Label(body,textvariable=self.scope_text,style="Muted.TLabel",wraplength=780)
        self.scope_label.grid(row=3,column=0,sticky="ew",pady=(0,5))
        bar=ttk.Frame(body);bar.grid(row=4,column=0,sticky="ew");bar.columnconfigure(0,weight=1)
        self.result_label=tk.StringVar(w,value="Kết quả • chưa khảo sát")
        ttk.Label(bar,textvariable=self.result_label,font=("Segoe UI",11,"bold")).grid(row=0,column=0,sticky="w")
        self.export_btn=ttk.Button(bar,text="Xuất báo cáo…",command=self.export,state="disabled");self.export_btn.grid(row=0,column=1,sticky="e")
        controls=ttk.Frame(body);controls.grid(row=5,column=0,sticky="ew",pady=(4,5))
        self.filter_combo=ttk.Combobox(controls,textvariable=self.filter_var,values=list(FILTERS),state="readonly",width=20);self.filter_combo.pack(side="left")
        ttk.Label(controls,text="Tìm:",style="Muted.TLabel").pack(side="left",padx=(9,5))
        self.search_entry=ttk.Entry(controls,textvariable=self.query_var,width=16);self.search_entry.pack(side="left",fill="x",expand=True)
        ttk.Button(controls,text="Bỏ lọc",command=self.reset_filters).pack(side="left",padx=(7,0))
        table=ttk.Frame(body);table.grid(row=6,column=0,sticky="nsew");self.table_frame=table
        self.tree=ttk.Treeview(table,columns=("kind","path","value","state"),show="headings",selectmode="browse",height=4)
        for col,heading,width,stretch in (("kind","Loại",145,False),("path","Đường dẫn / ID",325,True),("value","Giá trị",160,False),("state","Trạng thái",105,False)):
            self.tree.heading(col,text=heading);self.tree.column(col,width=width,minwidth=80,anchor="w",stretch=stretch)
        self.tree.tag_configure("review",background="#FFF3DC",foreground="#754B00")
        self.tree.tag_configure("protected",background="#EDF5F6",foreground="#224D57")
        self.tree.tag_configure("unknown",background="#F4F4F4",foreground="#575F6E")
        y=ttk.Scrollbar(table,orient="vertical",command=self.tree.yview);x=ttk.Scrollbar(table,orient="horizontal",command=self.tree.xview)
        self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
        self.tree.grid(row=0,column=0,sticky="nsew");y.grid(row=0,column=1,sticky="ns");x.grid(row=1,column=0,sticky="ew")
        table.rowconfigure(0,weight=1);table.columnconfigure(0,weight=1)
        self.empty=tk.Label(table,text="Chưa có dữ liệu. Chọn phạm vi hoặc thử mẫu.",bg=CARD,fg=MUTED,font=("Segoe UI",10),padx=10,pady=7)
        self.empty.place(relx=.5,rely=.53,anchor="center")
        self.tree.bind("<<TreeviewSelect>>",self._selection)
        nav=ttk.Frame(body);nav.grid(row=7,column=0,sticky="ew",pady=(5,1));self.pagination=nav
        self.prev_btn=ttk.Button(nav,text="← Trước",command=lambda:self.move_page(-1),state="disabled");self.prev_btn.pack(side="left")
        ttk.Label(nav,textvariable=self.page_text,style="Muted.TLabel").pack(side="left",padx=8)
        self.next_btn=ttk.Button(nav,text="Sau →",command=lambda:self.move_page(1),state="disabled");self.next_btn.pack(side="left")
        ttk.Label(nav,text="Xuất tất cả mục",style="Muted.TLabel").pack(side="right")
        detail_wrap=tk.Frame(body,bg=CARD,highlightthickness=1,highlightbackground=LINE);detail_wrap.grid(row=8,column=0,sticky="ew",pady=(5,5));detail_wrap.columnconfigure(0,weight=1)
        tk.Label(detail_wrap,text="CHI TIẾT / LÝ DO",bg=CARD,fg=MUTED,font=("Segoe UI",9,"bold"),padx=9,pady=2).grid(row=0,column=0,sticky="w")
        self.detail=tk.Text(detail_wrap,height=3,wrap="word",bg=CARD,fg=INK,padx=9,pady=4,borderwidth=0,font=("Segoe UI",10),state="disabled",takefocus=1)
        self.detail.grid(row=1,column=0,sticky="ew")
        ds=ttk.Scrollbar(detail_wrap,orient="vertical",command=self.detail.yview);ds.grid(row=1,column=1,sticky="ns");self.detail.configure(yscrollcommand=ds.set)
        footer=ttk.Frame(body);footer.grid(row=9,column=0,sticky="ew");self.footer=footer
        self.progress=ttk.Progressbar(footer,mode="indeterminate",length=85);self.progress.pack(side="left",padx=(0,9))
        self.status_label=ttk.Label(footer,textvariable=self.status,wraplength=665);self.status_label.pack(fill="x",expand=True)
        self._control_widgets=[self.path_entry,self.browse_btn,self.start_btn,self.demo_btn]
        self._readonly_widgets=[self.app_combo,self.days_combo,self.limit_combo,self.scenario_combo]
        def resize(e):
            width=max(200,e.width-34)
            self.hint_label.configure(wraplength=width)
            self.scope_label.configure(wraplength=width)
            self.status_label.configure(wraplength=max(160,width-95))
        body.bind("<Configure>",resize)
        w.bind("<Control-f>",lambda _:self.search_entry.focus_set())
        w.bind("<Control-F>",lambda _:self.search_entry.focus_set())
        w.bind("<Escape>",lambda _:self.cancel() if self.job else None)
        w.update_idletasks()
        chrome=max(0,w.winfo_reqheight()-table.winfo_reqheight())
        minimum_height=max(650,chrome+115)
        w.minsize(1000,minimum_height)
        w.geometry(f"1180x{max(745,minimum_height)}")

    def reset_filters(self):
        self.filter_var.set("Tất cả")
        self.query_var.set("")

    def _set_detail(self,text):
        self.detail.configure(state="normal");self.detail.delete("1.0","end")
        self.detail.insert("1.0",text);self.detail.configure(state="disabled")

    def select_mode(self,mode,initial=False):
        if self.job is not None:return
        self.mode=mode
        if not initial:
            self.generation+=1;self.path_var.set("");self._clear_result()
            # Search/status filters describe the current tab, not another mode.
            self.filter_var.set(next(k for k,v in FILTERS.items() if v=="all"))
            self.query_var.set("")
        h,desc,button,_=MODE_COPY[mode]
        self.heading.set(h);self.hint.set(desc);self.start_btn.configure(text=button)
        for widget in (self.app_combo,self.app_label):
            widget.grid() if mode in ("scan","native") else widget.grid_remove()
        lab=mode in ("fixture","recovery")
        for widget in (self.path_label,self.path_entry,self.browse_btn):
            widget.grid_remove() if lab else widget.grid()
        for widget in (self.scenario_label,self.scenario_combo):
            widget.grid() if mode=="recovery" else widget.grid_remove()
        self.demo_btn.configure(text="Thử trên mẫu…" if lab else "Demo mẫu")
        for widget in (self.limit_label,self.limit_combo):
            widget.grid() if mode=="scan" else widget.grid_remove()
        for widget in (self.days_label,self.days_combo):
            widget.grid() if mode in ("retention","native") else widget.grid_remove()
        self.tree.heading("path",text="Bước / ghi chú" if lab else "Đường dẫn / ID")
        self.tree.heading("kind",text="Bước" if lab else "Loại")
        self.tree.heading("value",text={"scan":"Dung lượng logic","retention":"Tuổi hoạt động","git":"Tình trạng","native":"Logic / allocation chính","fixture":"Bằng chứng","recovery":"Bằng chứng"}[mode])
        self._refresh_controls()
        if not initial:self.status.set("Chưa khảo sát chế độ này. Không thay đổi dữ liệu.")

    def browse(self):
        if self.mode=="retention":
            value=filedialog.askopenfilename(parent=self.window,title=MODE_COPY[self.mode][3],
                       filetypes=[("Metadata JSON","*.json")])
        else:value=filedialog.askdirectory(parent=self.window,title=MODE_COPY[self.mode][3],mustexist=True)
        if value:self.path_var.set(value)

    def _refresh_controls(self):
        busy=self.job is not None
        for widget in self._control_widgets:widget.configure(state="disabled" if busy else "normal")
        for widget in self._readonly_widgets:widget.configure(state="disabled" if busy else "readonly")
        for mode,b in self.mode_buttons.items():b.configure(style="Selected.Side.TButton" if mode==self.mode else "Side.TButton",state="disabled" if busy or mode==self.mode else "normal")
        self.cancel_btn.configure(state="normal" if busy and self.job.cancellable and not self.job.stop.is_set() else "disabled")
        self.export_btn.configure(state="normal" if not busy and self.result is not None else "disabled")

    def _clear_result(self):
        self.result=None;self.page=0;self.indices=[];self.row_map={}
        for item in self.tree.get_children():self.tree.delete(item)
        for v in self.title_vars+self.metric_vars:v.set("—")
        self.scope_text.set("Chưa có kết quả.");self.page_text.set("0 mục")
        self.result_label.set("Kết quả • chưa khảo sát");self.empty.configure(text="Chưa có dữ liệu. Chọn phạm vi hoặc thử mẫu.");self.empty.place(relx=.5,rely=.53,anchor="center")
        self._set_detail("Chọn một hàng để xem lý do và bằng chứng chi tiết.");self.prev_btn.configure(state="disabled");self.next_btn.configure(state="disabled")
        self.export_btn.configure(state="disabled")

    def _input_changed(self,*_):
        self.generation+=1
        self._clear_result()
        if self.job and self.job.cancellable:
            self.job.cancel()
            self.status.set("Phạm vi đã đổi; đang bỏ kết quả cũ.")
        elif self.job is None:self.status.set("Thông tin đã đổi. Khảo sát lại để tạo kết quả mới.")

    def start(self,demo=False):
        if self.job is not None:return
        path=self.path_var.get().strip()
        if not path and not demo and self.mode not in ("fixture","recovery"):
            messagebox.showwarning("Thiếu đường dẫn","Hãy chọn phạm vi cần kiểm tra.",parent=self.window);return
        try:
            days=int(self.days_var.get());limit=int(self.limit_var.get())
            if limit not in (1000,5000,10000) or days not in (30,60,90):raise ValueError()
            app=next(k for k,v in APP_LABELS.items() if v==self.app_var.get())
        except (ValueError,StopIteration):
            messagebox.showwarning("Thông tin chưa đúng","Kiểm tra ứng dụng, giới hạn và số ngày.",parent=self.window);return
        mode=self.mode
        lab=mode in ("fixture","recovery")
        if lab and demo and not messagebox.askyesno("Chỉ thử trên mẫu tự tạo",
                "Tạo mẫu tại TEMP, thực hành trên mẫu đó. Không chọn tệp thật.\nMẫu và nhật ký được giữ lại; bước thử không thể hủy giữa chừng. Tiếp tục?",parent=self.window):
            return
        scenario=SCENARIOS[self.scenario_var.get()]
        self.generation+=1;self._clear_result()
        self.job=Job(self.generation,"observe",lambda j:observe(j,mode,app,path,days,limit,demo,scenario=scenario),
                     seconds=45 if mode=="git" or lab else 25,cancellable=not lab).start()
        self.empty.configure(text="Đang xử lý…");self.result_label.set("Đang khảo sát");self.status.set("Đang khảo sát…");self.progress.start(15);self._refresh_controls()
        self.window.after(80,self._poll)

    def cancel(self):
        if self.job and self.job.cancel():
            self.generation+=1;self._clear_result()
            self.status.set("Đã yêu cầu dừng; chờ thao tác I/O hiện tại kết thúc.")
            self._refresh_controls()

    def _poll(self):
        if self.job is None:return
        job=self.job;done=job.poll()
        if done is None:
            if not job.stop.is_set() and job.operation!="export":
                phase,n=job.state();self.status.set(phase+(f" {n:,} mục" if n is not None else ""))
            self.window.after(80,self._poll);return
        self.job=None;self.progress.stop()
        kind,value=done
        if self.closing:
            self.window.destroy();return
        if job.operation=="export":
            self.status.set(f"Đã lưu báo cáo mới: {value} | Kiểm tra trước khi chia sẻ." if kind=="ok" else "Không lưu được: "+str(value))
        elif job.token!=self.generation or kind!="ok":
            self._clear_result()
            self.empty.configure(text="Không có kết quả: đã dừng." if job.token!=self.generation else "Không có kết quả: kiểm tra lỗi ở thanh trạng thái.")
            self.result_label.set("Đã dừng" if job.token!=self.generation else "Không hoàn thành")
            self.status.set("Đã hủy / phạm vi thay đổi; không giữ kết quả." if job.token!=self.generation else str(value))
        else:
            self.result=value
            for i,(title,metric) in enumerate(value.summary()):
                self.title_vars[i].set(title);self.metric_vars[i].set(metric)
            suffix=" | CHƯA ĐẦY ĐỦ: có giới hạn hoặc lỗi truy cập." if value.partial else ""
            self.scope_text.set(value.label+suffix)
            self.result_label.set("Kết quả • CHƯA ĐẦY ĐỦ" if value.partial else ("Kết quả • mẫu tổng hợp" if value.demo else "Kết quả • chỉ đọc"))
            if value.mode=="native":
                self.status.set("Native metadata đã đối chiếu; allocation luồng chính không phải dung lượng thu hồi. Khóa tệp thật chưa thử.")
            elif value.mode=="scan":
                self.status.set(f"Logic duy nhất đã biết: {value.data['known_unique_logical_bytes']:,} B | Không phải dung lượng có thể thu hồi."+
                                (" | Xem lỗi trong báo cáo." if value.partial else ""))
                if value.partial:
                    self._set_detail("Lỗi/giới hạn: "+"; ".join(value.data["issues"][:8])+
                                     ("; đạt giới hạn" if value.data["truncated"] else ""))
            elif value.mode in ("fixture","recovery"):self.status.set("Kết thúc lab mẫu. Xem trạng thái từng bước; không có thao tác dữ liệu thật. Mẫu và nhật ký được giữ tại TEMP.")
            else:self.status.set("Hoàn thành đề xuất; không xác minh được byte có thể thu hồi, không xóa.")
            self.page=0;self._repage()
        self._refresh_controls()

    def _filter_changed(self,*_):
        self._set_detail("")
        self.page=0;self._repage()

    def _repage(self):
        if self.result is None:return
        self.indices=list(filtered_indices(self.result,FILTERS.get(self.filter_var.get(),"all"),self.query_var.get()))
        self.page=min(self.page,max(0,(len(self.indices)-1)//PAGE_SIZE))
        self._render_page()

    def _render_page(self):
        if self.result is None:return
        from gui_model import row_status
        for item in self.tree.get_children():self.tree.delete(item)
        self.row_map.clear()
        start=self.page*PAGE_SIZE;count=len(self.indices)
        for i in self.indices[start:start+PAGE_SIZE]:
            row=self.result.rows[i]
            iid=self.tree.insert("","end",values=display_row(self.result.mode,row),tags=(row_status(self.result.mode,row),))
            self.row_map[iid]=i
        empty=("Không có mục khớp bộ lọc" if self.query_var.get().strip() or FILTERS.get(self.filter_var.get(),"all")!="all" else "0 mục")
        if count:self.empty.place_forget()
        else:self.empty.configure(text=empty);self.empty.place(relx=.5,rely=.53,anchor="center")
        self.result_label.set(f"Kết quả • {count:,} / {len(self.result.rows):,}" + (" • CHƯA ĐẦY ĐỦ" if self.result.partial else ""))
        self.page_text.set((f"{start+1}–{min(start+PAGE_SIZE,count)} / {count:,}" if count else empty)
                           +f"  (toàn bộ {len(self.result.rows):,})")
        self.prev_btn.configure(state="normal" if start>0 else "disabled")
        self.next_btn.configure(state="normal" if start+PAGE_SIZE<count else "disabled")

    def move_page(self,delta):
        self.page=max(0,self.page+delta);self._repage();self._set_detail("")

    def _selection(self,_event=None):
        if self.result is None:return
        i=self.row_map.get(self.tree.focus())
        if i is not None:self._set_detail(detail_text(self.result.mode,self.result.rows[i]))
        else:self._set_detail("")

    def export(self):
        if self.result is None or self.job is not None:return
        p=filedialog.asksaveasfilename(parent=self.window,title="Lưu báo cáo mới bên ngoài phạm vi",
             defaultextension=".json",filetypes=[("JSON","*.json")] if self.result.mode in ("fixture","recovery") else [("JSON","*.json"),("CSV","*.csv")])
        if p:self.export_to(p)

    def export_to(self,p):
        if self.result is None or self.job is not None:return False
        captured=self.result
        if captured.mode in ("fixture","recovery") and Path(p).suffix.lower()!=".json":
            self.status.set("Lab chỉ xuất JSON để giữ đủ bằng chứng.");return False
        self.job=Job(self.generation,"export",lambda j:captured.export(p),cancellable=False,seconds=60).start()
        self.status.set("Đang lưu báo cáo mới; không ghi đè, không thể hủy bước xuất đang chạy.")
        self.progress.start(15);self._refresh_controls();self.window.after(80,self._poll)
        return True

    def close(self):
        if self.job is None:self.window.destroy();return
        if not self.job.cancellable:
            self.status.set("Đang xử lý bước không thể hủy; vui lòng chờ hoàn tất trước khi đóng.");return
        if messagebox.askyesno("Dừng khảo sát","Hủy kết quả đang chạy và đóng sau khi thao tác đọc hiện tại dừng?",parent=self.window):
            self.closing=True;self.cancel()

def launch():
    try:window=tk.Tk()
    except Exception as e:raise RuntimeError("Không mở được Tkinter/display. Dùng CLI demo/scan.") from e
    AgentCleanerUI(window)
    window.mainloop()
