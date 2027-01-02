"""A certified browser origin belongs to one app target, even after deletion."""
import hashlib
import json

from django.db import IntegrityError, transaction

from .models import ProxyOrigin


def target_key(app):
    # Include the tunnel generation, account and destination. Never recycle
    # a retired origin: a browser may retain origin-scoped storage or passwords.
    identity = [app.pk, app.peer_id, app.peer.public, app.peer.router.owner_id,
                app.scheme, app.lan_ip, app.port, app.login_mode]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def reserve(app):
    return reserve_key(target_key(app))


def reserve_key(key):
    while True:
        current = ProxyOrigin.objects.filter(target=key).first()
        if current:
            return current.pk.hex
        free = ProxyOrigin.objects.filter(target__isnull=True).first()
        if not free:
            # A simultaneous first open may have claimed the last origin.
            current = ProxyOrigin.objects.filter(target=key).first()
            return current.pk.hex if current else None
        try:
            # Compare and swap. Concurrent opens may compete for either
            # the same free name or two names for the same target.
            with transaction.atomic():
                if ProxyOrigin.objects.filter(pk=free.pk, target__isnull=True).update(target=key):
                    return free.pk.hex
        except IntegrityError:
            return ProxyOrigin.objects.get(target=key).pk.hex
