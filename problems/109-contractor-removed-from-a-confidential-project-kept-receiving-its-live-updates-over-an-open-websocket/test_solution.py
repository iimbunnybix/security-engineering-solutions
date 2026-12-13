import unittest

from solution import Forbidden, LiveHub, MembershipService, NaiveLiveHub, leaked_messages

PROJECT = "acquisition"
MESSAGES = 500


def setup_hub(hub_class):
    """A project with an employee and a contractor, both subscribed."""
    memberships = MembershipService()
    memberships.add_member(PROJECT, "employee")
    memberships.add_member(PROJECT, "contractor")
    hub = hub_class(memberships)
    employee = hub.connect("employee")
    contractor = hub.connect("contractor")
    hub.subscribe(employee, PROJECT)
    hub.subscribe(contractor, PROJECT)
    return memberships, hub, employee, contractor


class ReproduceProblem(unittest.TestCase):
    def test_removed_contractor_still_receives_updates(self):
        memberships, hub, _, contractor = setup_hub(NaiveLiveHub)
        memberships.remove_member(PROJECT, "contractor")
        hub.publish(PROJECT, "comment-1")
        self.assertIn("comment-1", contractor.received)

    def test_every_update_after_removal_leaks(self):
        self.assertEqual(leaked_messages(NaiveLiveHub, MESSAGES), MESSAGES)


class FixAuthorizeEveryDelivery(unittest.TestCase):
    def test_no_update_leaks_after_removal(self):
        self.assertEqual(leaked_messages(LiveHub, MESSAGES), 0)

    def test_removed_user_is_told_access_was_revoked(self):
        memberships, _, _, contractor = setup_hub(LiveHub)
        memberships.remove_member(PROJECT, "contractor")
        self.assertEqual(contractor.received, [f"access-revoked:{PROJECT}"])

    def test_remaining_members_still_receive_updates(self):
        memberships, hub, employee, _ = setup_hub(LiveHub)
        memberships.remove_member(PROJECT, "contractor")
        hub.publish(PROJECT, "comment-1")
        self.assertEqual(employee.received, ["comment-1"])

    def test_removal_that_bypassed_the_event_is_caught_at_delivery(self):
        memberships, hub, _, contractor = setup_hub(LiveHub)
        # Simulates a change made directly in the database, with no event fired.
        memberships.members[PROJECT].discard("contractor")
        hub.publish(PROJECT, "comment-1")
        self.assertEqual(contractor.received, [])
        self.assertNotIn(PROJECT, contractor.subscriptions)

    def test_every_open_tab_of_the_removed_user_is_revoked(self):
        memberships, hub, _, first_tab = setup_hub(LiveHub)
        second_tab = hub.connect("contractor")
        hub.subscribe(second_tab, PROJECT)
        memberships.remove_member(PROJECT, "contractor")
        hub.publish(PROJECT, "comment-1")
        self.assertNotIn("comment-1", first_tab.received + second_tab.received)

    def test_non_member_cannot_subscribe(self):
        _, hub, _, _ = setup_hub(LiveHub)
        outsider = hub.connect("outsider")
        with self.assertRaises(Forbidden):
            hub.subscribe(outsider, PROJECT)

    def test_re_added_member_can_subscribe_again(self):
        memberships, hub, _, contractor = setup_hub(LiveHub)
        memberships.remove_member(PROJECT, "contractor")
        memberships.add_member(PROJECT, "contractor")
        hub.subscribe(contractor, PROJECT)
        hub.publish(PROJECT, "comment-2")
        self.assertIn("comment-2", contractor.received)


if __name__ == "__main__":
    unittest.main()
