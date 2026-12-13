"""Live updates kept flowing to users after they lost access to a project.

The collaboration app checked project membership once, when a browser
subscribed to a project's live channel over its WebSocket. Fan-out then sent
every update to every subscriber. A contractor removed from a confidential
project kept their tab open and received every comment and file name for
weeks, because nothing re-checked access after the subscription was made.
The fix authorizes every delivery and drops subscriptions as soon as access
is revoked.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class Forbidden(Exception):
    """Raised when a user subscribes to a project they cannot read."""


class MembershipService:
    """Source of truth for who may read which project."""

    def __init__(self) -> None:
        self.members: dict[str, set[str]] = {}
        self.removal_listeners = []

    def add_member(self, project_id: str, user_id: str) -> None:
        self.members.setdefault(project_id, set()).add(user_id)

    def remove_member(self, project_id: str, user_id: str) -> None:
        """Revoke access and tell interested components (such as the live hub)."""
        self.members.get(project_id, set()).discard(user_id)
        for listener in self.removal_listeners:
            listener(project_id, user_id)

    def can_read(self, user_id: str, project_id: str) -> bool:
        return user_id in self.members.get(project_id, set())


@dataclass
class Connection:
    """One open WebSocket and the messages pushed down it."""
    user_id: str
    received: list[str] = field(default_factory=list)
    subscriptions: set[str] = field(default_factory=set)


class NaiveLiveHub:
    """Original hub: authorization only at subscribe time."""

    def __init__(self, memberships: MembershipService):
        self.memberships = memberships
        self.connections: list[Connection] = []

    def connect(self, user_id: str) -> Connection:
        connection = Connection(user_id)
        self.connections.append(connection)
        return connection

    def subscribe(self, connection: Connection, project_id: str) -> None:
        if not self.memberships.can_read(connection.user_id, project_id):
            raise Forbidden(project_id)
        connection.subscriptions.add(project_id)

    def publish(self, project_id: str, message: str) -> None:
        """Push to every subscriber."""
        for connection in self.connections:
            # Bug: whether this user may still read the project is never asked again.
            if project_id in connection.subscriptions:
                connection.received.append(message)


class LiveHub(NaiveLiveHub):
    """Fixed hub: revoke on removal, and authorize each delivery as a backstop."""

    def __init__(self, memberships: MembershipService):
        super().__init__(memberships)
        memberships.removal_listeners.append(self.revoke)

    def revoke(self, project_id: str, user_id: str) -> None:
        """Drop the user's subscriptions to this project on every open connection."""
        for connection in self.connections:
            if connection.user_id == user_id and project_id in connection.subscriptions:
                connection.subscriptions.discard(project_id)
                # Tell the client so the UI can show "you no longer have access".
                connection.received.append(f"access-revoked:{project_id}")

    def publish(self, project_id: str, message: str) -> None:
        """Push only to subscribers who may read the project right now."""
        for connection in self.connections:
            if project_id not in connection.subscriptions:
                continue
            # Backstop for missed or delayed removal events (e.g. a hub restart
            # replaying old subscriptions, or a removal made directly in the DB).
            if not self.memberships.can_read(connection.user_id, project_id):
                connection.subscriptions.discard(project_id)
                continue
            connection.received.append(message)


def leaked_messages(hub_class, messages_after_removal: int) -> int:
    """Contractor subscribed while a member, then removed; count updates they still get."""
    memberships = MembershipService()
    memberships.add_member("acquisition", "employee")
    memberships.add_member("acquisition", "contractor")
    hub = hub_class(memberships)
    contractor = hub.connect("contractor")
    hub.subscribe(contractor, "acquisition")
    memberships.remove_member("acquisition", "contractor")
    for index in range(messages_after_removal):
        hub.publish("acquisition", f"comment-{index}")
    leaked = 0
    for message in contractor.received:
        if message.startswith("comment-"):
            leaked += 1
    return leaked
