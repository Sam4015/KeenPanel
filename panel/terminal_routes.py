"""Only the verified Home IPv4 of the selected router can be an SSH endpoint."""
import hashlib
import json

from django.utils import timezone

from .models import TerminalGrant
from .wireguard import HubError, application_lan


def home(peer):
    try:
        return application_lan(peer, confirmed_only=True)
    except (HubError, ValueError):
        return ""


def binding(peer, address):
    # The tunnel identifies the route. Only LAN bindings include the destination.
    identity = [peer.pk, peer.public, peer.ip, peer.router_id, peer.router.owner_id, address]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def destination(peer, signature):
    lan = home(peer)
    if lan and signature == binding(peer, lan):
        return lan
    return ""


def live_grants():
    now = timezone.now()
    return TerminalGrant.objects.filter(redeemed=True, expires__gt=now, session__expire_date__gt=now)


def active_targets(peer):
    if not peer.enabled or peer.deleting:
        return set()
    rows = live_grants().filter(peer=peer).values_list("binding", "port")
    return {(ip, port) for signature, port in rows if (ip := destination(peer, signature))}
