"""WTForms validation classes for document sharing and permission updates."""

from flask_wtf import FlaskForm
from wtforms import EmailField, SelectChoice, SelectField, SubmitField
from wtforms.validators import DataRequired, Email, Length


def _strip(value: str | None) -> str | None:
    return value.strip() if isinstance(value, str) else value


_PERMISSION_CHOICES = [
    SelectChoice("view", "View Only"),
    SelectChoice("download", "View & Download"),
]


class NandiniShareDocumentForm(FlaskForm):
    """Owner form to grant view or download access to a specific user."""

    recipient_email = EmailField(
        "Colleague Email Address",
        filters=[_strip],
        validators=[
            DataRequired(message="Recipient email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    permission = SelectField(
        "Permission Level",
        choices=_PERMISSION_CHOICES,
        validators=[DataRequired()],
    )
    submit = SubmitField("Grant Access")


class NandiniUpdatePermissionForm(FlaskForm):
    """Owner form to update an active share's permission level."""

    permission = SelectField(
        "Permission Level",
        choices=_PERMISSION_CHOICES,
        validators=[DataRequired()],
    )
    submit = SubmitField("Update")
