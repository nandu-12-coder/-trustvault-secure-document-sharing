"""Authentication forms with server-side input validation and password policy."""

import re

from flask_wtf import FlaskForm
from wtforms import BooleanField, EmailField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError


def validate_strong_password(_form: FlaskForm, field: PasswordField) -> None:
    """Enforce baseline password complexity for new TrustVault accounts."""
    value = field.data or ""
    if (
        not re.search(r"[A-Z]", value)
        or not re.search(r"[a-z]", value)
        or not re.search(r"\d", value)
        or not re.search(r"[^A-Za-z0-9]", value)
    ):
        raise ValidationError(
            "Password must include uppercase, lowercase, a number, and a special character."
        )


def _strip_text(value: str | None) -> str | None:
    """Trim leading and trailing whitespace from form text inputs."""
    return value.strip() if isinstance(value, str) else value


class NandiniRegistrationForm(FlaskForm):
    """Server-side validated user registration form."""

    full_name = StringField(
        "Full Name",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=120, message="Full name must be between 2 and 120 characters."),
        ],
    )
    email = EmailField(
        "Email Address",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=10, max=128, message="Password must be between 10 and 128 characters."),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Create Account")


class NandiniLoginForm(FlaskForm):
    """Server-side validated user login form."""

    email = EmailField(
        "Email Address",
        filters=[_strip_text],
        validators=[
            DataRequired(message="Email address is required."),
            Email(message="Please enter a valid email address."),
            Length(max=255),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(message="Password is required.")],
    )
    remember_me = BooleanField("Remember Me", default=False)
    submit = SubmitField("Sign In")


class NandiniChangePasswordForm(FlaskForm):
    """Validated password-change form requiring current password verification."""

    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(message="Current password is required.")],
    )
    new_password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=10, max=128, message="Password must be between 10 and 128 characters."),
            validate_strong_password,
        ],
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("new_password", message="New passwords do not match."),
        ],
    )
    submit = SubmitField("Update Password")
