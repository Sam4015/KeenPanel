"""KeeneticOS catalog and sequential, explicitly approved installations."""
from datetime import timedelta
from functools import wraps
import logging
from urllib.parse import urlsplit

from django.core.exceptions import ObjectDoesNotExist
from django.db import connections, transaction
from django.db.models import Max, Q
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.http import require_POST

from . import notifications
from .management.commands.check_status import (
    _firmware_version_key, probe_connection, probe_firmware_update, request_firmware_update,
)
from .models import Connection, FirmwareBatch, Router
from .traffic import identity
from .wg_onboarding import LoginBusy, login_lock
from .wg_transport import valid_endpoint
from .wireguard import HubError

logger = logging.getLogger(__name__)
VERIFY_FOR = timedelta(minutes=10)
DAY = timedelta(days=1)


def eligible(c):
    if c.status != 'online' or c.wg_tls_pin == 'pending':
        return False
    if c.wg_peer_id and (c.wg_peer.deleting or c.wg_peer.tunnel[0] != 'online'):
        return False
    try:
        if c.wg_peer_id and c.wg_peer.router.wireguardlease.released_at:
            return False
        return valid_endpoint(c, urlsplit(c.endpoint))
    except (HubError, ObjectDoesNotExist, ValueError):
        return False


def latest_route(routes):
    return max(routes, key=lambda c: (c.firmware_update_at.timestamp() if c.firmware_update_at else 0,
                                      bool(c.wg_peer_id), -c.pk), default=None)


def pick(routes):
    """Use one online RCI route per router. Never switch endpoints after confirmation."""
    online = [c for c in routes if eligible(c)]
    return latest_route([c for c in online if c.firmware_update_available]) or latest_route(online)


def snapshot(c):
    # No credentials or raw addresses in the queue or in the browser.
    profile = salted_hmac("firmware-profile", repr(identity(c)), algorithm="sha256").hexdigest()
    return dict(pk=c.pk, router=c.router_id, name=c.router.name, profile=profile)


def offer(c):
    if c and c.firmware_update_available and _firmware_version_key(c.firmware_update_version):
        return dict(snapshot(c), version=c.firmware_update_version,
                    checked=c.firmware_update_at.isoformat() if c.firmware_update_at else "")
    return None


def approval(owner_id, items):
    return salted_hmac("firmware-approval", repr((owner_id, items)), algorithm="sha256").hexdigest()


def revision(user):
    last = Connection.objects.filter(router__owner=user).aggregate(last=Max("firmware_update_at"))["last"]
    changed = FirmwareBatch.objects.filter(owner=user).values_list("updated", flat=True).first()
    return f"{last}/{changed}"


def controls(user, clients):
    batch = FirmwareBatch.objects.filter(owner=user).first()
    offers = []
    enabled = False
    last = None
    for item in clients:
        route = pick(item["connections"])
        item["can_check"] = bool(route)
        enabled |= bool(route)
        checked = latest_route(item["connections"])
        if checked and checked.firmware_update_at and (last is None or checked.firmware_update_at > last):
            last = checked.firmware_update_at
        target = offer(route)
        if target:
            item["target"] = target
            item["approval"] = approval(user.pk, [target])
            offers.append(target)
        if batch and batch.due:
            item["in_progress"] = batch.items[batch.position]["router"] == item["router"].pk
    return dict(batch=batch, ready=len(offers), can_check=enabled, last=last,
                show=any(item["connections"] for item in clients) or bool(batch and batch.due),
                approval=approval(user.pk, sorted(offers, key=lambda item: item["router"])))


def exclusive(view):
    """Serialize legacy maintenance forms and the new queue across web workers."""
    @wraps(view)
    def wrapped(request, *args, **kwargs):
        try:
            with login_lock(f"firmware-{request.user.pk}"):
                if not FirmwareBatch.objects.filter(owner=request.user, due__isnull=False).exists():
                    return view(request, *args, **kwargs)
        except LoginBusy:
            pass
        notifications.warning(request, "Уже выполняется проверка или обновление KeeneticOS. Дождитесь окончания.")
        return redirect(reverse("clients") + "?updates=1")
    return wrapped


@require_POST
@exclusive
def start(request):
    action = request.POST.get("action")
    scope = request.POST.get("scope", "")
    back = reverse("clients") + "?updates=1"
    routers = Router.objects.filter(owner=request.user).exclude(wg__deleting=True).order_by("pk")
    if scope != "all":
        pk = notifications.number(scope)
        if not pk:
            return redirect(back)
        routers = routers.filter(pk=pk)
    items = []
    for router in routers.prefetch_related("connections__wg_peer__router__wireguardlease"):
        c = pick(router.connections.all())
        if c:
            item = snapshot(c) if action == "check" else offer(c)
            if item:
                items.append(item)
    if not items:
        notifications.warning(request, "Нет доступных роутеров для этой операции.")
    elif action == "check" or (
        action == "install" and request.POST.get("confirm") == "install"
        and constant_time_compare(request.POST.get("approval", ""), approval(request.user.pk, items))
    ):
        now = timezone.now()
        FirmwareBatch.objects.update_or_create(owner=request.user, defaults=dict(
            items=items, position=0, failures=0, phase=action, created=now, due=now, deadline=None,
            message="Проверка версий в очереди" if action == "check" else "Установка в очереди"))
    else:
        notifications.warning(request, "Список или версия изменились. Проверьте обновления и подтвердите заново.")
    return redirect(back)


def current(owner_id, item):
    c = Connection.objects.select_related("router", "wg_peer__router__wireguardlease").filter(
        pk=item["pk"], router_id=item["router"], router__owner_id=owner_id,
        router__owner__is_active=True, router__owner__must_change_password=False,
    ).exclude(router__wg__deleting=True).first()
    if not c or (c.wg_peer_id and (not getattr(c.wg_peer.router, "wireguardlease", None)
                                 or c.wg_peer.router.wireguardlease.released_at)):
        return None
    if snapshot(c) == {key: item[key] for key in ("pk", "router", "name", "profile")}:
        return c


@transaction.atomic
def save_catalog(c, update):
    available = update["available"] if update else None
    c.firmware_update_available = available
    c.firmware_update_version = update["version"] if available else ""
    c.firmware_update_at = timezone.now()
    c.save(update_fields=["firmware_update_available", "firmware_update_version", "firmware_update_at"])
    # A previous route to this router must not keep an obsolete update badge.
    if update:
        Connection.objects.filter(router_id=c.router_id, firmware_update_available=True).exclude(pk=c.pk).update(
            firmware_update_available=None, firmware_update_version="", firmware_update_at=None)


def check(owner_id, item):
    c = current(owner_id, item)
    if not c or not eligible(c):
        return False
    previous = c.firmware_update_version
    result = probe_firmware_update(c)
    c = current(owner_id, item)
    if not c:
        return False
    save_catalog(c, result)
    if c.firmware_update_version and c.firmware_update_version != previous:
        notifications.record(owner_id, "info", f"«{c.router.name}» · Доступна KeeneticOS {c.firmware_update_version}.")
    return result is not None


def finish(batch, message, failed=False):
    batch.phase = "stopped" if failed else "done"
    batch.due = batch.deadline = None
    batch.message = message
    batch.items = []
    batch.save()
    notifications.record(batch.owner_id, "warning" if failed else "success", message)


def stop(batch, reason):
    name = batch.items[batch.position]["name"]
    finish(batch, f"«{name}» · {reason} Очередь остановлена.", failed=True)


def next_item(batch):
    batch.position += 1
    total = len(batch.items)
    if batch.position == total:
        if batch.phase == "check":
            finish(batch, f"KeeneticOS · Проверено {total-batch.failures} из {total}. Ошибок: {batch.failures}.",
                   failed=bool(batch.failures))
        else:
            finish(batch, f"KeeneticOS · Обновлено {total} из {total}. Связь и версии проверены.")
        return
    batch.deadline = None
    batch.due = timezone.now()
    batch.message = f"Выполнено {batch.position} из {total}"
    batch.save()


def verify(batch, item, c):
    if timezone.now() >= batch.deadline:
        return stop(batch, "Не удалось подтвердить новую версию за 10 минут. Проверьте роутер.")
    ok, version = probe_connection(c)
    if not ok or not version or _firmware_version_key(version) != _firmware_version_key(item["version"]):
        batch.due = timezone.now() + timedelta(seconds=30)
        batch.save(update_fields=["due"])
        return
    c = current(batch.owner_id, item)
    if not c:
        return stop(batch, "Подключение изменилось.")
    with transaction.atomic():
        now = timezone.now()
        c.firmware = version
        c.firmware_at = c.checked_at = now
        c.status = "online"
        c.save(update_fields=["firmware", "firmware_at", "checked_at", "status"])
        save_catalog(c, {"available": False})
        notifications.record(batch.owner_id, "success", f"«{c.router.name}» · Установлена KeeneticOS {version}.")
        batch.phase = "install"
        next_item(batch)


def advance(batch):
    item = batch.items[batch.position]
    name = item["name"]
    if batch.phase == "check":
        batch.message = f"Проверяем «{name}» · {batch.position + 1} из {len(batch.items)}"
        batch.save()
        if not check(batch.owner_id, item):
            batch.failures += 1
            notifications.record(batch.owner_id, "warning", f"«{name}» · Не удалось проверить KeeneticOS.")
        return next_item(batch)
    c = current(batch.owner_id, item)
    if not c:
        return stop(batch, "Роутер или подключение изменились.")
    if batch.phase == "verify":
        return verify(batch, item, c)
    if batch.phase != "install" or timezone.now() - batch.created > timedelta(hours=2):
        return stop(batch, "Подтвердите установку заново.")
    if not eligible(c) or offer(c) != item:
        return stop(batch, "Нет связи или изменились данные обновления.")
    batch.message = f"Сверяем версию · {name}"
    batch.save()
    update = probe_firmware_update(c)
    c = current(batch.owner_id, item)
    if not c or not eligible(c) or offer(c) != item:
        return stop(batch, "Изменились данные подключения.")
    if not update or not update["available"] or update["version"] != item["version"]:
        save_catalog(c, update)
        return stop(batch, "Предложенная версия больше не подтверждается.")
    # Commit the non-replayable boundary BEFORE sending the installation request.
    # After a restart the only permitted operation on this step is a read.
    now = timezone.now()
    batch.phase = "verify"
    batch.due = now + timedelta(seconds=60)
    batch.deadline = now + VERIFY_FOR
    batch.message = f"«{name}» · Установка и перезагрузка"
    with transaction.atomic():
        batch.save()
        Connection.objects.filter(router_id=c.router_id).update(
            firmware_update_available=None, firmware_update_version="", firmware_update_at=None)
    if not request_firmware_update(c):
        return stop(batch, "Роутер не подтвердил команду. Проверьте его состояние.")
    batch.message = f"«{name}» · Ждём связь и KeeneticOS {item['version']}"
    batch.save()


def process_due():
    now = timezone.now()
    owner = FirmwareBatch.objects.filter(due__lte=now).order_by("due").values_list("owner_id", flat=True).first()
    if owner is None:
        return False
    with login_lock(f"firmware-{owner}"):
        batch = FirmwareBatch.objects.filter(owner_id=owner, due__lte=now).first()
        if batch:
            try:
                advance(batch)
            except Exception as exc:
                logger.warning("Firmware queue interrupted for account %s (%s)", owner, type(exc).__name__)
                batch.refresh_from_db()
                if batch.due:
                    stop(batch, "Ошибка выполнения. Проверьте состояние роутера.")
    return True


def daily_checks():
    """Never install automatically. Check each online router at most once per day."""
    cutoff = timezone.now() - DAY
    candidates = Router.objects.filter(owner__is_active=True, owner__must_change_password=False).exclude(
        wg__deleting=True).annotate(last=Max("connections__firmware_update_at"))
    for router in candidates.filter(Q(last__isnull=True) | Q(last__lte=cutoff)).filter(
            connections__status="online").distinct().prefetch_related("connections__wg_peer__router__wireguardlease"):
        c = pick(router.connections.all())
        if c:
            yield router.owner_id, snapshot(c)


def tick(daily):
    try:
        if process_due():
            return
        candidate = next(daily, None)
        if candidate:
            owner, item = candidate
            with login_lock(f"firmware-{owner}"):
                recent = Connection.objects.filter(router_id=item["router"], firmware_update_at__gt=timezone.now() - DAY)
                if (not FirmwareBatch.objects.filter(owner_id=owner, due__isnull=False).exists()
                        and not recent.exists()):
                    check(owner, item)
    except LoginBusy:
        pass
    except Exception as exc:
        logger.warning("Firmware worker failed (%s)", type(exc).__name__)
    finally:
        connections.close_all()
