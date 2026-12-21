"""Composition root for the source ports. Bind once before starting any services."""

from ztatement import adapters
from ztatement.source.ports import (
    CardNotifier,
    ObservationSource,
    RoleCatalog,
    SourceProtocol,
)

roles: RoleCatalog = adapters.Roles()
protocol: SourceProtocol = adapters.V1()


def observations() -> ObservationSource:
    return adapters.observations()


def notifier(hook) -> CardNotifier:
    return adapters.notifier(hook)
