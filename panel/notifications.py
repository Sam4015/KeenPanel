"""Private, bounded, per-account activity. No raw device responses or system logs."""
import logging
from functools import partial
from hashlib import sha256

from django.contrib import messages as flash
from django.db import DatabaseError, transaction
from django.http import HttpResponseBadRequest, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from .models import PanelEvent, RemovalNotice, RemovalResult

LIMIT = 200
PAGE = 25
MONITOR_SETUP = "Настраиваем мониторинг интерфейсов для текущих и новых клиентов."


def inbox(owner):
    return PanelEvent.objects.filter(owner=owner).exclude(text="")


def record(owner_id, level, text, **fields):
    entry = PanelEvent.objects.create(owner_id=owner_id, level=level, text=str(text)[:800], **fields)
    history = PanelEvent.objects.filter(owner_id=owner_id, pending=None)
    history = history.filter(level="login") if level == "login" else history.exclude(level="login")
    cutoff = history.order_by("-pk").values_list("pk", flat=True)[LIMIT:LIMIT + 1]
    history.filter(pk__lte=cutoff).delete()
    return entry


def login(router, purpose):
    """Report new sessions only. Diagnostics must never turn a valid login into a failure."""
    try:
        record(router.owner_id, "login", f"«{router.name}» · {purpose}", read=True)
    except DatabaseError:
        logging.getLogger(__name__).warning("Could not save login event")


def notify(level, request, message, **kwargs):
    # Keep immediate feedback in forms. Redirects and reloads must not duplicate it.
    getattr(flash, level)(request, message, **kwargs)
    if request.user.is_authenticated and kwargs.get("extra_tags") != "client-removed":
        record(request.user.pk, level, message)


success = partial(notify, "success")
info = partial(notify, "info")
warning = partial(notify, "warning")
error = partial(notify, "error")


@transaction.atomic
def progress(peer, reason=""):
    # The hidden marker for a cleared event dies with its peer. Never store a
    # retry timestamp in the signature: an unchanged blocker is one event.
    state = sha256(reason.encode()).hexdigest()
    existing = PanelEvent.objects.filter(pending=peer)
    if existing.filter(state=state).exists():
        return
    existing.delete()
    title = f"«{peer.router.name}»"
    retry = ("Повторим через 180 минут." if reason.startswith("Правило или привязка изменены.")
             else "Повторим автоматически.")
    text = (f"{title} · Удаление приостановлено. {reason} {retry}" if reason
            else f"{title} · Удаление началось. Панель проверяет отзыв доступа.")
    record(peer.router.owner_id, "warning" if reason else "info", text, pending=peer, state=state)


def completed(router, result, *, remaining_ports=()):
    warning = bool(result and result != RemovalResult.CONFIRMED)
    text = f"Клиент «{router.name}» удалён. Ключ на сервере отозван."
    if remaining_ports:
        ports = ", ".join(map(str, remaining_ports))
        text += (f" Нет связи по туннелю. Проверьте на роутере старый профиль AmneziaWG "
                 f"и правила панели для портов TCP {ports}.")
        warning = True
    elif result:
        text += " " + RemovalResult(result).label
    record(router.owner_id, "warning" if warning else "success", text)


def number(value):
    return int(value) if value.isascii() and value.isdigit() and len(value) <= 18 else 0


def event_item(event):
    item = {"id": event.pk, "level": event.level, "text": event.text, "read": event.read,
            "date": timezone.localtime(event.created_at).strftime("%d.%m %H:%M:%S"),
            "url": reverse("router", args=[event.pending.router_id]) if event.pending_id else ""}
    # Present earlier setup notices consistently without rewriting the journal.
    if event.text == "Настраиваем Syslog для текущих и новых клиентов.":
        item["text"] = MONITOR_SETUP
    if event.interface_title:
        item.update(interface=event.interface_title, source="Syslog" if event.state == "syslog" else "RCI")
        if event.interface_connection_id:
            path = reverse("router", args=[event.interface_connection.router_id])
            item["url"] = f"{path}?interfaces={event.interface_connection_id}#network"
    return item


@never_cache
@require_http_methods(["GET", "POST"])
def center(request):
    all_entries = inbox(request.user)
    logins = request.GET.get("logins") == "1"
    entries = all_entries.filter(level="login") if logins else all_entries.exclude(level="login")
    if request.method == "POST":
        action = request.POST.get("action")
        last = number(request.POST.get("last", ""))
        if not last or action not in ("read", "read_all", "clear_all"):
            return HttpResponseBadRequest()
        # A concurrent arrival must not disappear under an older clear/read action.
        with transaction.atomic():
            visible = entries.filter(pk__lte=last)
            if action == "clear_all":
                visible.filter(pending__isnull=False).update(text="", read=True)
                visible.filter(pending__isnull=True).delete()
                if not logins:
                    RemovalNotice.objects.filter(owner=request.user).delete()
            elif action == "read_all":
                visible.update(read=True)
            else:
                visible.filter(pk=last).update(read=True)

    result = {"unread": all_entries.filter(read=False).count()}
    if request.GET.get("count") == "1":
        return JsonResponse(result)
    before = number(request.GET.get("before", ""))
    if before:
        entries = entries.filter(pk__lt=before)
    rows = list(entries.select_related("pending", "interface_connection")
                .only("id", "level", "text", "read", "created_at", "state", "interface_title",
                      "pending__router_id", "interface_connection__router_id").order_by("-pk")[:PAGE + 1])
    result["more"] = len(rows) > PAGE
    result["items"] = [event_item(e) for e in rows[:PAGE]]
    return JsonResponse(result)
