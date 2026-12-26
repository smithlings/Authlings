# 15 Federation and enterprise

Inside a company, login is rarely one password check. A SAML assertion, a Kerberos ticket, an NTLM handshake, an LDAP bind, a RADIUS reply, a SCIM request and an SSH certificate each vouch for someone, and each has a spot where the receiver reads something that was never covered by the proof. I picked the ones I have seen go wrong. A SAML library verified one element and then logged in another (XML signature wrapping, and ruby-saml in CVE-2024-45409). A service accepted a Kerberos ticket without asking who held its session key, and a stolen krbtgt key was still accepted after a reset. NTLM responses got relayed to a server the client never meant. An LDAP bind with an empty password came back as success. A RADIUS reply passed on an MD5 check that Blast-RADIUS breaks (CVE-2024-3596). A SCIM PATCH without a path set roles. An SSH certificate with no principals matched everyone (CVE-2024-7594). The SAML and Kerberos exercises run on small models in the chapter, in `saml_model/` and `kerberos_model/`, because a real XML-DSig stack or a KDC would bury the one point each one makes.

## Exercises

| #   | Exercise                       | Kind  | The hole                                                       |
| --- | ------------------------------ | ----- | -------------------------------------------------------------- |
| 01  | `forge_signature_wrapping`     | forge | a signed assertion behind an unsigned one                      |
| 02  | `use_the_signed_element`       | fix   | the subject read from the first assertion, not the signed one  |
| 03  | `digest_from_signed_info`      | fix   | a DigestValue searched for in the whole document               |
| 04  | `assertion_conditions`         | fix   | InResponseTo never checked, so unsolicited logins are accepted |
| 05  | `kerberos_authenticator`       | fix   | a ticket accepted without an authenticator                     |
| 06  | `forge_golden_ticket`          | forge | a TGT minted with the krbtgt key                               |
| 07  | `krbtgt_reset_twice`           | fix   | one reset leaves the stolen krbtgt key accepted                |
| 08  | `ntlm_relay_target_name`       | fix   | a response for another target accepted                         |
| 09  | `ldap_empty_password`          | fix   | an unauthenticated bind taken as a login                       |
| 10  | `radius_message_authenticator` | fix   | a response without Message-Authenticator accepted              |
| 11  | `scim_patch_attributes`        | fix   | a path-less PATCH that sets roles                              |
| 12  | `ssh_cert_empty_principals`    | fix   | a certificate with no principals valid for any user            |
| 13  | `mixed_sso_login`              | mixed | wrapped subject, account key and session id in one SP          |

## Specs

Status as of 2026-12, from [guides/spec-status.md](../../guides/spec-status.md) where it lists them. I read the texts on 2026-12-15.

- SAML 2.0 Core and Profiles, sections 2.5.1.2, 2.5.1.4, 4.1.4.3, 4.1.4.5 and 5.4.2: OASIS Standard, stable
- Somorovsky et al., "On Breaking SAML: Be Whoever You Want to Be", USENIX Security 2012: paper
- GitHub Security Lab, ruby-saml CVE-2025-25291 and CVE-2025-25292, and GHSA-jw9c-mfg7-9rx2 (CVE-2024-45409): advisories
- RFC 4120, Kerberos V5, sections 1.1, 3.2.3, 5.3 and 7.5.1: RFC, Proposed Standard
- Microsoft, AD Forest Recovery, resetting the krbtgt password: vendor documentation
- MITRE ATT&CK T1558.001 and T1557.001: living knowledge base
- MS-NLMP, section 2.2.2.1: Microsoft open specification
- RFC 4513, LDAP authentication methods, sections 5.1.1, 5.1.2 and 6.3.1: RFC, Proposed Standard
- RFC 2865 and RFC 2869 section 5.14: RFC, Draft Standard and Informational. draft-ietf-radext-deprecating-radius-10, section 4.6: Internet-Draft, not yet an RFC. CVE-2024-3596
- RFC 7643 section 2.1 and RFC 7644 sections 3.5.2.1 to 3.5.2.3: RFC, Proposed Standard
- draft-miller-ssh-cert-06 section 2.1: Internet-Draft. OpenSSH 10.3 release notes. CVE-2024-7594. The old PROTOCOL.certkeys was removed from openssh-portable in May 2025

## In real code

Use a maintained library for each protocol: `python3-saml` or `ruby-saml` for SAML, the operating system's GSSAPI or SSPI for Kerberos and NTLM, `ldapjs` or `ldap3` for LDAP, FreeRADIUS for RADIUS. They still leave to the caller what to do with what they return: which element the subject comes from, the Audience, Recipient and InResponseTo checks, the account key, who may set which SCIM attribute, whether an empty password reaches the directory at all, and which principals a certificate authority puts in a certificate.
