# Azure Secure Landing Zone Blueprint (Terraform + Checkov)

Hardened **Infrastructure-as-Code (IaC)** blueprint for UK South (`uksouth`) demonstrating **Shift-Left Cloud Security** aligned with **CIS Azure Benchmark** and **Microsoft SC-500** principles.

## Security Controls Enforced in `main.tf`
1. **Zero-Trust Networking (`azurerm_network_security_group`):** Private subnet with explicit **Default-Deny Inbound** (`priority 4096`) and internal-only `443` HTTPS allow rule (zero public SSH/RDP exposure).
2. **Hardened Storage (`azurerm_storage_account`):** Enforces `TLS1_2`, `https_traffic_only_enabled = true`, `allow_nested_items_to_be_public = false`, disables static shared access keys (`shared_access_key_enabled = false` → Entra ID RBAC only), and sets network `default_action = "Deny"`.
3. **Hardened Key Vault (`azurerm_key_vault`):** Enforces **Entra ID RBAC** (`enable_rbac_authorization = true`), **Purge Protection**, **90-day Soft Delete**, and **Public Network Access Disabled**.

## Verify Locally With Checkov (Policy-as-Code)
```bash
checkov -d . --framework terraform
```
