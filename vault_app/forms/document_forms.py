"""WTForms definitions for TrustVault document upload and management."""

from flask_wtf import FlaskForm
from flask_wtf.file import FileAllowed, FileField, FileRequired
from wtforms import StringField, SubmitField
from wtforms.validators import DataRequired, Length

ALLOWED_EXTENSIONS = ["pdf", "png", "jpg", "jpeg", "txt", "csv", "docx", "xlsx"]


class NandiniUploadForm(FlaskForm):
    """Validated document upload form."""

    title = StringField(
        "Document Title",
        filters=[lambda v: v.strip() if isinstance(v, str) else v],
        validators=[
            DataRequired(message="Document title is required."),
            Length(min=2, max=200, message="Title must be between 2 and 200 characters."),
        ],
    )
    document = FileField(
        "Select Confidential File",
        validators=[
            FileRequired(message="Please choose a file to upload."),
            FileAllowed(
                ALLOWED_EXTENSIONS,
                message="Allowed file types: PDF, PNG, JPG, JPEG, TXT, CSV, DOCX, XLSX.",
            ),
        ],
    )
    submit = SubmitField("Encrypt & Upload")
