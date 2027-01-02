from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.urls import reverse

from panel.first_login import initial_password, setup_key
from panel.models import User


class Command(BaseCommand):
    help = "Создать первого администратора или показать ссылку до смены временного пароля."

    def add_arguments(self, parser):
        parser.add_argument("--create", action="store_true")

    def handle(self, *args, **options):
        key = setup_key()
        password = initial_password(key)
        if options["create"]:
            if User.objects.exists():
                raise CommandError("В панели уже есть пользователи. Данные входа не изменены.")
            User.objects.create_superuser("admin", password=password, must_change_password=True)
            return

        admin = User.objects.filter(username="admin", is_active=True, is_superuser=True,
                                    must_change_password=True).first()
        if not admin or not admin.check_password(password):
            self.stdout.write("Первичный вход не требуется. Используйте действующие данные панели.")
            return

        url = f"https://{settings.ALLOWED_HOSTS[0]}{reverse('login')}#setup={key}"
        line = "═" * 42
        self.stdout.write("\n" + line)
        self.stdout.write(self.style.SUCCESS("  KeenPanel  •  ПЕРВЫЙ ВХОД"))
        self.stdout.write(line)
        self.stdout.write("  Логин              admin")
        self.stdout.write("  Временный пароль   admin")
        self.stdout.write("\n  Откройте личную ссылку целиком")
        self.stdout.write(url)
        self.stdout.write("\n  Смените пароль при первом входе.")
        self.stdout.write("  Не передавайте ссылку другим людям.")
        self.stdout.write(line)
