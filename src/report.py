import json
from datetime import datetime
from pathlib import Path
from fpdf import FPDF

from src.models import Alert

def report_pdf(alerts: list[Alert], total_packets: int, pcap_name: str, output_path: str):

    pdf = FPDF()
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "PCAP Security Analysis Report", new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.ln(5)

    

