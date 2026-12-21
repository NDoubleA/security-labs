terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy = false
    }
  }
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "sec" {
  name     = "rg-kofi-sec-blueprint-uk"
  location = "uksouth"
  tags = {
    environment = "production"
    owner       = "security-engineering"
    managed_by  = "terraform"
  }
}

# 1. Zero-Trust Network: VNet + Subnet + Default-Deny Inbound NSG
resource "azurerm_virtual_network" "vnet" {
  name                = "vnet-sec-uk-01"
  address_space       = ["10.20.0.0/16"]
  location            = azurerm_resource_group.sec.location
  resource_group_name = azurerm_resource_group.sec.name
}

resource "azurerm_subnet" "app" {
  name                 = "snet-app-private"
  resource_group_name  = azurerm_resource_group.sec.name
  virtual_network_name = azurerm_virtual_network.vnet.name
  address_prefixes     = ["10.20.1.0/24"]
}

resource "azurerm_network_security_group" "nsg" {
  name                = "nsg-app-deny-all"
  location            = azurerm_resource_group.sec.location
  resource_group_name = azurerm_resource_group.sec.name

  security_rule {
    name                       = "AllowHTTPSInbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "10.20.0.0/16"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "app_nsg" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.nsg.id
}

# 2. Hardened Storage Account (TLS 1.2, HTTPS-only, Zero Public Blob Access)
resource "azurerm_storage_account" "secure_store" {
  name                            = "stkofisecblueprintuk01"
  resource_group_name             = azurerm_resource_group.sec.name
  location                        = azurerm_resource_group.sec.location
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
  }
}

# 3. Hardened Azure Key Vault (Entra ID RBAC + Soft Delete + Purge Protection)
resource "azurerm_key_vault" "kv" {
  name                        = "kv-kofi-sec-uk-01"
  location                    = azurerm_resource_group.sec.location
  resource_group_name         = azurerm_resource_group.sec.name
  tenant_id                   = data.azurerm_client_config.current.tenant_id
  sku_name                    = "standard"
  enable_rbac_authorization   = true
  purge_protection_enabled    = true
  soft_delete_retention_days  = 90
  public_network_access_enabled = false

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
  }
}
