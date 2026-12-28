from django.core.management.base import BaseCommand
from django.utils import timezone

from panel.management.commands.check_status import probe_panel
from panel.models import PanelLink, WireGuardPeer
from panel.wg_setup import resume_sni


class Command(BaseCommand):
    help = "Check HTTPS availability of router and additional web panels."

    def handle(self, *args, **options):
        for panel in PanelLink.objects.iterator():
            status = PanelLink.Status.ONLINE if probe_panel(panel) else PanelLink.Status.OFFLINE
            updated = PanelLink.objects.filter(
                pk=panel.pk, domain=panel.domain, router_id=panel.router_id, owner_id=panel.owner_id,
                kind=panel.kind, checked_at=panel.checked_at,
            ).update(status=status, checked_at=timezone.now())
            if (updated and panel.router_id and panel.kind == PanelLink.Kind.ROUTER
                    and panel.checked_at is None and status == PanelLink.Status.ONLINE):
                peer = WireGuardPeer.objects.filter(router_id=panel.router_id, router__owner_id=panel.owner_id).first()
                if peer:
                    resume_sni(peer, verified_link=panel.domain)
