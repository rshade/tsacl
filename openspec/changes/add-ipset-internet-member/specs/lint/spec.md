# Lint Delta

## MODIFIED Requirements

### Requirement: Invalid ipset members are errors

Lint SHALL report one `ipset-member-invalid` error when an ipset member
does not parse. The finding SHALL name the set and the member. It SHALL
NOT call the control plane. `autogroup:internet`, bare or under an
operation, parses; any other autogroup does not.

#### Scenario: A bare name is not a member

- **WHEN** an ipset member is `gw` and a host named `gw` exists
- **THEN** lint reports one `ipset-member-invalid` error naming that set
  and `gw`

#### Scenario: autogroup:internet is a member and another autogroup is not

- **WHEN** one ipset is `["add autogroup:internet", "remove 8.8.8.0/24"]`
  and another is `["autogroup:member"]`
- **THEN** lint reports exactly one `ipset-member-invalid` error, for the
  `autogroup:member` member
