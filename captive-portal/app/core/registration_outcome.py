"""
Registration outcome decision (single source of truth).

``decide_registration_outcome`` is a pure function: it takes plain values and
returns what the /register handler will do for them. The handler in
blueprints/portal.py calls it to gate the password step and the admin-approval
branch, and the read-only /register/preview-outcome endpoint calls the very
same function to describe the result to the user before they submit. Change the
rules here and both follow.

``registration_outcome_items`` turns an outcome into the bullet text shown in
the "What happens next?" box.
"""

from dataclasses import dataclass

# Outcome codes ------------------------------------------------------------
AUTO_CONFIRM = 'auto_confirm'            # allowed, no password: register now, email with Accept link + timeout
AUTO_TRUSTED = 'auto_trusted'            # allowed, device already validated for this user: register now, no Accept step
PASSWORD_AUTO = 'password_auto'          # allowed + network needs password: password, register now, no Accept step
ADMIN_APPROVAL = 'admin_approval'        # not allowed, no password: request goes to an administrator
PASSWORD_ADMIN = 'password_admin'        # not allowed + network needs password: password first, then administrator
NO_NETWORK = 'no_network'                # no usable network detected (handler registers without a VLAN)
BLOCKED = 'blocked'                      # administrator has blocked this user
UNKNOWN = 'unknown'                      # preview only: cannot tell, UI shows its generic text


@dataclass(frozen=True)
class RegistrationDecision:
    code: str
    blocked: bool
    password_required: bool      # the password / ownership step runs before approval
    needs_approval: bool         # request is sent to an administrator
    needs_confirmation: bool     # user gets the Accept link with a timeout (auto-registered only)


def decide_registration_outcome(
    *,
    selected_vlan,
    effective_allowed,
    vlan_requires_password: bool,
    ownership_validated: bool,
    reassignment: bool = False,
    user_blocked: bool = False,
    require_approval_every_device: bool = False,
    password_approval_mode=None,
) -> RegistrationDecision:
    """
    selected_vlan           VLAN the device is registering onto (detected WiFi
                            VLAN, or the chosen wired VLAN); falsy if unknown.
    effective_allowed       set of VLAN ids the user may join without approval
                            (domain policy + per-user overrides - per-user denies).
    vlan_requires_password  True if that VLAN has require_password set.
    ownership_validated     device.ownership_validated for THIS user and device
                            (False for a new owner / fresh device).
    """
    if user_blocked:
        return RegistrationDecision(BLOCKED, True, False, False, False)

    # Password step (portal.py: "Password-required VLAN handling").
    password_required = bool(
        selected_vlan and vlan_requires_password and (reassignment or not ownership_validated)
    )
    # A successful password check marks the device ownership as validated.
    validated_after = bool(ownership_validated or password_required)

    # Approval check (portal.py: "Approval check").
    needs_approval = bool(selected_vlan and selected_vlan not in effective_allowed)
    if reassignment:
        # Reassignments also honour account-level approval policy.
        needs_approval = needs_approval or bool(
            require_approval_every_device
            or (selected_vlan and vlan_requires_password
                and password_approval_mode == 'admin_required')
        )

    if needs_approval:
        code = PASSWORD_ADMIN if password_required else ADMIN_APPROVAL
        return RegistrationDecision(code, False, password_required, True, False)

    needs_confirmation = not validated_after
    if not selected_vlan:
        code = NO_NETWORK
    elif password_required:
        code = PASSWORD_AUTO
    elif needs_confirmation:
        code = AUTO_CONFIRM
    else:
        code = AUTO_TRUSTED
    return RegistrationDecision(code, False, password_required, False, needs_confirmation)


def _timeout_text(timeout_text=None, timeout_minutes=None) -> str:
    """Duration shown in the box: always from the live timeout, never a hardcoded '2 minutes'."""
    if timeout_text:
        return timeout_text
    if timeout_minutes is not None:
        from core.portal_utils import format_duration
        try:
            return format_duration(int(timeout_minutes) * 60)
        except (TypeError, ValueError):
            pass
    from core.portal_utils import wifi_confirm_timeout_text
    return wifi_confirm_timeout_text()


def registration_outcome_items(code, *, network=None, timeout_text=None,
                               timeout_minutes=None,
                               email_domain=None, domain_password=False):
    """Return the list of bullet strings for an outcome code (plain text)."""
    timeout_text = _timeout_text(timeout_text, timeout_minutes)
    on_net = f" on {network}" if network else ""
    if domain_password and email_domain:
        pw_kind = (f"your {email_domain} email password (or your network password, "
                   "if you have one)")
    else:
        pw_kind = "your network password"
    no_pw_yet = ("If you have not set a network password yet, we will email you a link "
                 "to create one; then come back to this page and enter it.")

    if code == AUTO_CONFIRM:
        return [
            f"This email address is pre-approved{on_net}, so no administrator approval is needed "
            "and your device is registered straight away.",
            "We will email you to say a new device has been registered. You must click "
            f"\u201cAccept and Keep Access\u201d in that email within {timeout_text}, "
            "otherwise the device will be unregistered and will lose internet access.",
            "If you did not register this device, use the Block or Unregister link in the email.",
        ]
    if code == AUTO_TRUSTED:
        return [
            f"This email address is pre-approved{on_net}, so no administrator approval is needed "
            "and your device is registered straight away.",
            "You have already confirmed this device, so there is nothing to accept. "
            "We will still email you a confirmation.",
        ]
    if code == PASSWORD_AUTO:
        return [
            f"This email address is pre-approved{on_net}, so no administrator approval is needed.",
            f"This network requires a password. After you continue you will be asked for {pw_kind}. "
            + no_pw_yet,
            "Once the password is verified your device is registered straight away and we email you "
            "a confirmation. Because the password proves the device is yours, there is no accept "
            "step and no time limit.",
        ]
    if code == ADMIN_APPROVAL:
        return [
            f"This email address is not pre-approved{on_net}, so your request will be sent to an "
            "administrator, who must approve it before your device is registered.",
            "Until then the device has no access. If it is approved we will email you a confirmation "
            "(there is no accept step). If it is rejected, access stays blocked.",
            "The administrator may place you on a different network from the one you are using; "
            "if so, the email will tell you which network to connect to.",
        ]
    if code == PASSWORD_ADMIN:
        return [
            f"This email address is not pre-approved{on_net}, so your request will be sent to an "
            "administrator, who must approve it before your device is registered.",
            f"This network also requires a password. First you will be asked for {pw_kind}. "
            + no_pw_yet,
            "Once the administrator approves, we email you a confirmation. The password has already "
            "proved the device is yours, so there is no accept step. If the request is rejected, "
            "access stays blocked.",
        ]
    return []
