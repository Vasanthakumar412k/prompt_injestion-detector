import queue
import threading
from tkinter import filedialog, messagebox

import customtkinter as ctk

from agent import Agent
from workspace import run_task

ctk.set_appearance_mode("dark")
ACCENT, PANEL, BG = "#6366f1", "#17181c", "#0f1013"


class App(ctk.CTk):

    def __init__(self):
        super().__init__()
        self.title("Secure RAG")
        self.geometry("980x680")
        self.configure(fg_color=BG)
        self.jobs, self.events = queue.Queue(), queue.Queue()
        self.agent, self.busy, self.folder = None, True, None

        self.loader = ctk.CTkFrame(self, fg_color=BG)
        self.loader.place(relwidth=1, relheight=1)
        box = ctk.CTkFrame(self.loader, fg_color="transparent")
        box.place(relx=0.5, rely=0.5, anchor="center")
        ctk.CTkLabel(box, text="Secure RAG", font=("Segoe UI", 34, "bold")).pack(pady=10)
        self.load_text = ctk.CTkLabel(box, text="Starting", text_color="gray")
        self.load_text.pack(pady=6)
        bar = ctk.CTkProgressBar(box, width=320, mode="indeterminate", progress_color=ACCENT)
        bar.pack(pady=10)
        bar.start()

        threading.Thread(target=self.worker, daemon=True).start()
        self.after(50, self.poll)

    def build_chat(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        side = ctk.CTkFrame(self, width=240, corner_radius=0, fg_color=PANEL)
        side.grid(row=0, column=0, rowspan=3, sticky="nsew")
        ctk.CTkLabel(side, text="Your files", font=("Segoe UI", 18, "bold")).pack(padx=20, pady=16)
        self.add_button = ctk.CTkButton(side, text="+ Add files", fg_color=ACCENT,
                                        command=self.pick_files)
        self.add_button.pack(padx=20, fill="x")
        ctk.CTkButton(side, text="Choose folder", fg_color="#374151",
                      command=self.pick_folder).pack(padx=20, pady=(10, 0), fill="x")
        self.agent_mode = ctk.CTkSwitch(side, text="Folder agent", progress_color=ACCENT)
        self.agent_mode.pack(padx=20, pady=12)
        self.folder_label = ctk.CTkLabel(side, text="No folder", wraplength=200,
                                         text_color="gray")
        self.folder_label.pack(padx=20)
        self.file_list = ctk.CTkLabel(side, text="None yet", width=200,
                                      wraplength=200, justify="left")
        self.file_list.pack(padx=20, pady=16)

        self.chat = ctk.CTkTextbox(self, wrap="word", font=("Segoe UI", 14), fg_color=BG)
        self.chat.grid(row=0, column=1, sticky="nsew", padx=16, pady=(16, 0))
        self.chat.tag_config("who", foreground="#a5b4fc")
        self.chat.tag_config("note", foreground="#6b7280")
        self.chat.configure(state="disabled")
        self.status = ctk.CTkLabel(self, text="Ready", text_color="gray", anchor="w")
        self.status.grid(row=1, column=1, sticky="ew", padx=22)
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.grid(row=2, column=1, sticky="ew", padx=16, pady=(4, 16))
        self.entry = ctk.CTkEntry(row, height=44, placeholder_text="Ask anything...")
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.entry.bind("<Return>", lambda _: self.send())
        self.send_button = ctk.CTkButton(row, text="Send", width=90, height=44,
                                         fg_color=ACCENT, command=self.send)
        self.send_button.pack(side="right")

    def write(self, text, tag=None):
        self.chat.configure(state="normal")
        self.chat.insert("end", text, tag)
        self.chat.configure(state="disabled")
        self.chat.see("end")

    def set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.add_button.configure(state=state)
        self.send_button.configure(state=state)

    def pick_files(self):
        paths = filedialog.askopenfilenames()
        if paths and not self.busy:
            self.set_busy(True)
            self.jobs.put(("files", paths))

    def pick_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.folder = folder
            self.folder_label.configure(text=folder)
            self.agent_mode.select()

    def send(self):
        question = self.entry.get().strip()
        if not question or self.busy:
            return
        self.entry.delete(0, "end")
        self.write("You\n", "who")
        self.write(f"{question}\n\n")
        self.write("Assistant\n", "who")
        self.set_busy(True)
        if self.agent_mode.get() and self.folder:
            self.jobs.put(("task", (self.folder, question)))
        else:
            self.jobs.put(("ask", question))

    # Runs in the background so the window never freezes
    def worker(self):
        status = lambda text: self.events.put(("status", text))
        emit = lambda text: self.events.put(("token", text))
        try:
            self.agent = Agent(status)
        except Exception as error:
            status(f"Could not start: {error}")
            return
        def confirm(path, content):
            answer = queue.Queue()
            self.events.put(("confirm", (path, content, answer)))
            return answer.get()

        self.events.put(("ready", None))
        while True:
            kind, data = self.jobs.get()
            if kind == "ask":
                try:
                    self.events.put(("note", self.agent.ask(data, status, emit)))
                except Exception as error:
                    self.events.put(("note", f"Error: {error}"))
            elif kind == "task":
                try:
                    note = run_task(self.agent, *data, status, emit, confirm)
                except Exception as error:
                    note = f"Error: {error}"
                self.events.put(("note", note))
            else:
                for path in data:
                    try:
                        message = self.agent.add_file(path, status)
                    except Exception as error:
                        message = f"Could not add {path}: {error}"
                    self.events.put(("info", message))
            self.events.put(("done", None))

    def poll(self):
        while not self.events.empty():
            kind, data = self.events.get()
            if kind == "status":
                label = self.load_text if self.loader else self.status
                label.configure(text=f"{data}...")
            elif kind == "ready":
                self.build_chat()
                self.loader.destroy()
                self.loader = None
                self.set_busy(False)
            elif kind == "confirm":
                path, content, answer = data
                self.write(f"\nProposed {path}:\n{content}\n")
                answer.put(messagebox.askyesno(
                    "Save file?", f"Save {path}? The full content is shown in the chat."))
            elif kind == "token":
                self.write(data)
            elif kind == "note":
                self.write(f"\n{data}\n\n", "note")
            elif kind == "info":
                self.write(f"{data}\n\n", "note")
                self.file_list.configure(text="\n".join(self.agent.files) or "None yet")
            elif kind == "done":
                self.status.configure(text="Ready")
                self.set_busy(False)
        self.after(50, self.poll)


if __name__ == "__main__":
    App().mainloop()