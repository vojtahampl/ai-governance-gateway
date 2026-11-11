"""Tests for approval workflow — trigger logic and self-approval block."""

from app.admin_config.approval_service import requires_approval


class TestRequiresApproval:
    """Test which changes trigger the approval workflow."""

    def test_dlp_policy_block_to_allow_requires_approval(self):
        assert requires_approval(
            "dlp_policy_override",
            {"action": "BLOCK"},
            {"action": "ALLOW"},
        ) is True

    def test_dlp_policy_block_to_warn_requires_approval(self):
        assert requires_approval(
            "dlp_policy_override",
            {"action": "BLOCK"},
            {"action": "WARN"},
        ) is True

    def test_dlp_policy_warn_to_allow_no_approval(self):
        """WARN→ALLOW is not a BLOCK weakening, no approval needed."""
        assert requires_approval(
            "dlp_policy_override",
            {"action": "WARN"},
            {"action": "ALLOW"},
        ) is False

    def test_dlp_policy_allow_to_block_no_approval(self):
        """Strengthening policy doesn't need approval."""
        assert requires_approval(
            "dlp_policy_override",
            {"action": "ALLOW"},
            {"action": "BLOCK"},
        ) is False

    def test_dlp_policy_block_to_block_no_approval(self):
        """No change, no approval."""
        assert requires_approval(
            "dlp_policy_override",
            {"action": "BLOCK"},
            {"action": "BLOCK"},
        ) is False

    def test_system_rule_disable_requires_approval(self):
        assert requires_approval(
            "dlp_rule",
            {"is_system": True, "enabled": True},
            {"enabled": False},
        ) is True

    def test_custom_rule_disable_no_approval(self):
        """Non-system rules can be disabled without approval."""
        assert requires_approval(
            "dlp_rule",
            {"is_system": False, "enabled": True},
            {"enabled": False},
        ) is False

    def test_system_rule_enable_no_approval(self):
        """Enabling a system rule doesn't need approval."""
        assert requires_approval(
            "dlp_rule",
            {"is_system": True, "enabled": False},
            {"enabled": True},
        ) is False

    def test_rate_limit_change_no_approval(self):
        """Rate limit changes don't trigger approval workflow."""
        assert requires_approval(
            "rate_limit_tier",
            {"rpm": 60},
            {"rpm": 10},
        ) is False

    def test_unknown_entity_no_approval(self):
        assert requires_approval("unknown", {}, {}) is False

    # ── Security config ──────────────────────────────────────────

    def test_security_config_weaken_output_validator_requires_approval(self):
        """block → log weakens output validation, requires approval."""
        assert requires_approval(
            "security_config",
            {"config_key": "output_validator_mode", "current_mode": "block"},
            {"config_key": "output_validator_mode", "new_value": "log"},
        ) is True

    def test_security_config_weaken_output_validator_off_requires_approval(self):
        """block → off disables output validation entirely, requires approval."""
        assert requires_approval(
            "security_config",
            {"config_key": "output_validator_mode", "current_mode": "block"},
            {"config_key": "output_validator_mode", "new_value": "off"},
        ) is True

    def test_security_config_strengthen_no_approval(self):
        """log → block strengthens output validation, no approval needed."""
        assert requires_approval(
            "security_config",
            {"config_key": "output_validator_mode", "current_mode": "log"},
            {"config_key": "output_validator_mode", "new_value": "block"},
        ) is False

    def test_security_config_weaken_block_threshold_requires_approval(self):
        """high → critical raises the detection threshold (weakening), requires approval."""
        assert requires_approval(
            "security_config",
            {"config_key": "block_threshold", "current_value": "high"},
            {"config_key": "block_threshold", "new_value": "critical"},
        ) is True

    def test_security_config_lower_block_threshold_no_approval(self):
        """high → medium lowers the threshold (strengthening), no approval needed."""
        assert requires_approval(
            "security_config",
            {"config_key": "block_threshold", "current_value": "high"},
            {"config_key": "block_threshold", "new_value": "medium"},
        ) is False

    # ── Rate limit ───────────────────────────────────────────────

    def test_rate_limit_disable_rpm_requires_approval(self):
        """Setting RPM to 0 disables the rate limit — requires approval."""
        assert requires_approval(
            "rate_limit",
            {},
            {"rpm": 0, "tpd": 1000000},
        ) is True

    def test_rate_limit_disable_tpd_requires_approval(self):
        """Setting TPD to 0 disables the token budget — requires approval."""
        assert requires_approval(
            "rate_limit",
            {},
            {"rpm": 60, "tpd": 0},
        ) is True

    def test_rate_limit_normal_change_no_approval(self):
        """Normal RPM change (30→60) doesn't require approval."""
        assert requires_approval(
            "rate_limit",
            {},
            {"rpm": 60, "tpd": 1000000},
        ) is False
