"""SSH endpoints are restricted to this tunnel and its verified Home interface."""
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


def binding(peer, address=None):
    identity = [peer.pk, peer.public, peer.ip, peer.router_id, peer.router.owner_id]
    # Preserve pre-LAN tickets and saved host keys for the VPN endpoint only.
    if address and address != peer.ip:
        identity.append(address)
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def destination(peer, signature):
    if signature == binding(peer):
        return peer.ip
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
