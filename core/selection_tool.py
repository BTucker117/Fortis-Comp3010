#GUI Selection tool - Allows responses & prompts to be selected 
import tkinter as tk
from tkinter import scrolledtext, messagebox
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph
from reportlab.lib.styles import getSampleStyleSheet

def create_selection_window(text_widget):
    """Create a GUI window for text selection and PDF export."""
    selection_window = tk.Toplevel()
    selection_window.title("Select Text for Export")

    # Text widget to display the selected text
    selected_text_box = scrolledtext.ScrolledText(selection_window, wrap=tk.WORD, width=80, height=20)
    selected_text_box.pack(padx=10, pady=10)

    def on_select():
        """Copy selected text from the main window to the selection window."""
        try:
            start, end = text_widget.tag_ranges("sel")
            if start and end:
                selected_text = text_widget.get(start, end)
                selected_text_box.delete(1.0, tk.END)
                selected_text_box.insert(tk.END, selected_text)
            else:
                messagebox.showwarning("Warning", "Please select text first.")
        except tk.TclError:
            messagebox.showwarning("Warning", "No text selected.")

    def on_export_pdf():
        """Export selected text to PDF."""
        selected_text = selected_text_box.get(1.0, tk.END).strip()
        if selected_text:
            export_to_pdf(selected_text, "selected_response.pdf")
            messagebox.showinfo("Success", "Exported to selected_response.pdf")
        else:
            messagebox.showwarning("Warning", "No text to export.")

    # Buttons
    select_button = tk.Button(selection_window, text="Select Text", command=on_select)
    select_button.pack(pady=5)

    export_button = tk.Button(selection_window, text="Export to PDF", command=on_export_pdf)
    export_button.pack(pady=5)

    return selection_window

def export_to_pdf(text, filename="selected_response.pdf"):
    """Export text to PDF using ReportLab."""
    doc = SimpleDocTemplate(filename, pagesize=letter)
    styles = getSampleStyleSheet()
    story = [Paragraph(text, styles["Normal"])]
    doc.build(story)