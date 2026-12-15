package syncer

import "testing"

func TestValidatePolicyPayloadAcceptsWellFormedPolicies(t *testing.T) {
	good := map[string]string{
		KeyRRL:             `{"enabled":true,"per_ip_qps":100,"burst":200}`,
		KeyReverseZones:    `[]`,
		KeySubnetPolicies:  `[]`,
		KeyLocalOverrides:  `[]`,
		KeyWhitelist:       `["allowed.test"]`,
		KeyCustomBlocklist: `[]`,
		KeyKomdigiConfig:   `{"enabled":false}`,
		KeyBlockPageConfig: `{}`,
		KeyUnboundConfig:   `{"anything":"goes"}`,
		KeyTelemetryConfig: `{"mode":"adaptive","raw_retention_hours":24}`,
		KeyAlertRules:      `{}`,
		KeyWebhooks:        `[]`,
		"some_future_key":  `{"free":"form"}`,
	}
	for key, payload := range good {
		if err := ValidatePolicyPayload(key, payload); err != nil {
			t.Errorf("ValidatePolicyPayload(%q, %s) = %v, want nil", key, payload, err)
		}
	}
}

func TestValidatePolicyPayloadRejectsPayloadsThatWouldBreakSync(t *testing.T) {
	bad := map[string]string{
		KeyRRL:             `[1,2,3]`,
		KeyReverseZones:    `{"zone":"x"}`,
		KeySubnetPolicies:  `"not a list"`,
		KeyLocalOverrides:  `{"a":1}`,
		KeyWhitelist:       `{"x":1}`,
		KeyCustomBlocklist: `42`,
		KeyKomdigiConfig:   `[]`,
		KeyBlockPageConfig: `[]`,
		KeyTelemetryConfig: `{"mode":"bogus"}`,
		KeyAlertRules:      `[]`,
	}
	for key, payload := range bad {
		if err := ValidatePolicyPayload(key, payload); err == nil {
			t.Errorf("ValidatePolicyPayload(%q, %s) = nil, want error", key, payload)
		}
	}
	if err := ValidatePolicyPayload(KeyTelemetryConfig, `{"raw_retention_hours":999}`); err == nil {
		t.Error("out-of-range telemetry retention must be rejected")
	}
}
