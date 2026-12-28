"""Public installation metadata. No authenticated context is used here."""
from pathlib import Path

from django.http import HttpResponse, JsonResponse
from django.templatetags.static import static
from django.urls import reverse
from django.views.decorators.http import require_safe


APP_NAME = "KeenPanel"


@require_safe
def manifest(request):
    home = reverse("overview")
    return JsonResponse({
        "name": APP_NAME,
        "short_name": APP_NAME,
        "lang": "ru",
        "id": home,
        "scope": home,
        "start_url": home,
        "display": "standalone",
        "theme_color": "#ffffff",
        "background_color": "#f2f6fb",
        "icons": [
            {
                "src": static(f"panel/pwa/v1/{filename}.png"),
                "sizes": f"{size}x{size}",
                "type": "image/png",
                "purpose": purpose,
            }
            for filename, size, purpose in (
                ("icon-192", 192, "any"),
                ("icon-512", 512, "any"),
                ("maskable-512", 512, "maskable"),
            )
        ],
    }, content_type="application/manifest+json", headers={"Cache-Control": "no-cache"})


@require_safe
def worker(request):
    return HttpResponse(
        Path(__file__).with_name("service-worker.js").read_bytes(),
        content_type="text/javascript; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )
