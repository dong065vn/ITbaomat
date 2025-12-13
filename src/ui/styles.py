"""
UI Styles and Theme Configuration
"""

# Color scheme
COLORS = {
    "primary": "#667eea",
    "primary_dark": "#5a67d8",
    "secondary": "#764ba2",
    "success": "#28a745",
    "warning": "#ffc107",
    "danger": "#dc3545",
    "info": "#17a2b8",
    "light": "#f8f9fa",
    "dark": "#343a40",
    "white": "#ffffff",
    "black": "#000000",
    "gray": "#6c757d",
    "bg_dark": "#1e1e1e",
    "text_light": "#d4d4d4",
}

# Risk level colors
RISK_COLORS = {
    "critical": "#dc3545",
    "high": "#fd7e14",
    "medium": "#ffc107",
    "low": "#28a745",
    "unknown": "#6c757d",
    "safe": "#28a745",
}

# Fonts
FONTS = {
    "title": ("Arial", 20, "bold"),
    "subtitle": ("Arial", 12),
    "heading": ("Arial", 14, "bold"),
    "body": ("Arial", 10),
    "small": ("Arial", 9),
    "mono": ("Consolas", 9),
    "mono_large": ("Consolas", 10),
}

# Dimensions
DIMENSIONS = {
    "window_width": 1200,
    "window_height": 800,
    "min_width": 1000,
    "min_height": 700,
    "sidebar_width": 280,
    "header_height": 80,
    "padding": 10,
    "margin": 5,
}


def get_risk_color(risk_level: str) -> str:
    """Get color for risk level"""
    return RISK_COLORS.get(risk_level.lower(), RISK_COLORS["unknown"])


def get_risk_emoji(risk_level: str) -> str:
    """Get emoji for risk level"""
    emojis = {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🟢",
        "safe": "✅",
        "unknown": "⚪",
    }
    return emojis.get(risk_level.lower(), "⚪")
