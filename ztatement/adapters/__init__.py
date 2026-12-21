"""Select the bundled implementation for this release."""

from .rakazo.defaults import Roles as Roles, V1 as V1


def observations():
    from .rakazo.feed import Feed

    return Feed()


def notifier(hook):
    from .rakazo.cards import Webhook

    return Webhook(hook)
