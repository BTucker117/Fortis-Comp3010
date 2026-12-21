from fastapi import APIRouter, Depends, File, UploadKinds, HTTPException
from fastapi.responses import FileResponse
import pdfkit
import os
from datetime import datetime

router = APIRouter()

# Define the report directory
REPORT_DIR = "reports"
os.makedirs(REPORT_DIR, exist_ok=True)

@router.post("/api/report/generate")
async def generate_report(engagement_id: str):
    # Generate the report content (example: dummy data)
    report_content = f"Report for engagement {engagement_id}\nGenerated at: {datetime.now()}"
    
    # Save the report as a PDF
    report_path = os.path.join(REPORT_DIR, f"report_{engagement_id}.pdf")
    pdfkit.from_string(report_content, report_path)
    
    return {"report_path": report_path}

@router.get("/api/report/download/{report_id}")
async def download_report(report_id: str):
    report_path = os.path.join(REPORT_DIR, report_id)
    if not os.path.exists(report_path):
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(report_path)