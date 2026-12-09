terraform {
  required_providers {
    keysquid = {
      source  = "keysquid/keysquid"
      version = "~> 0.1"
    }
  }
}

# Credentials from the environment are preferred: KEYSQUID_AGENT_URL, KEYSQUID_CLIENT_ID, KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN).
provider "keysquid" {
  agent_url = "https://keysquid-agent.internal:8787"
}
