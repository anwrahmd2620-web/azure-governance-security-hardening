# Azure Governance & Security Hardening

![Azure](https://img.shields.io/badge/Microsoft_Azure-0078D4?logo=microsoftazure&logoColor=white)
![Terraform](https://img.shields.io/badge/Terraform-7B42BC?logo=terraform&logoColor=white)
![NIST CSF 2.0](https://img.shields.io/badge/NIST_CSF-2.0-1f6feb)
![Status](https://img.shields.io/badge/tested-passing-2ea44f)
Walkthrough Link: https://www.linkedin.com/feed/update/urn:li:activity:7533301018395115520/ 

> **Problem:** In the cloud, one over-privileged user or one wrong click can break production or run up a huge bill.
> **Solution:** Three layered governance controls in Azure: **who** can act (RBAC), **what** can be deployed (Azure Policy), and **how much** can be spent (Cost Management).
> **Result:** Each control was tested against a real violation. A read-only user was **denied**, an oversized VM was **blocked even for the Owner**, and spend is **monitored with early alerts**.

---

## Table of contents
- [Architecture](#architecture)
- [What I built](#what-i-built)
- [How the controls work](#how-the-controls-work)
- [Results and evidence](#results-and-evidence)
- [NIST CSF 2.0 mapping](#nist-csf-20-mapping)
- [Replicate it](#replicate-it)
- [Verification checklist](#verification-checklist)
- [Clean-up](#clean-up)
- [What I'd do in production](#what-id-do-in-production)
- [Lessons learned](#lessons-learned)

---

## Architecture

```mermaid
flowchart LR
    subgraph Entra["Microsoft Entra ID"]
        Admin["Admin<br/>(Owner)"]
        Dev["Junior Developer<br/>(no directory roles)"]
    end

    subgraph Sub["Azure Subscription"]
        subgraph RG["Resource Group: rg-lab05-gov-name"]
            RBAC["RBAC<br/>Reader role assignment"]
            POL["Azure Policy: Restrict-VM-Sizes<br/>Allowed: B1s, B1ms<br/>Effect: Deny"]
            BUD["Budget: Monthly-Lab-Budget<br/>$50 per month<br/>Alerts: 80% Actual, 100% Forecasted"]
        end
    end

    Email["Email alert"]

    Admin -- "1. creates user" --> Dev
    Admin -- "2. assigns role" --> RBAC
    RBAC -- "read-only access" --> Dev
    Admin -- "3. assigns policy" --> POL
    Admin -- "4. creates budget" --> BUD
    BUD -- "threshold crossed" --> Email
```

**Design decision:** Every control is scoped to **one resource group**, not the whole subscription. That keeps testing isolated and shows the principle of scope: a control should apply only where it's needed.

---

## What I built

| Layer | Azure service | Configuration | Purpose |
|---|---|---|---|
| **Who** | Microsoft Entra ID + RBAC | `Junior Developer` user with the **Reader** role on the resource group only | Least privilege: they can view, but can't create, change or delete |
| **What** | Azure Policy | Built-in *Allowed virtual machine size SKUs* definition, assigned as `Restrict-VM-Sizes`, allowing only `Standard_B1s` and `Standard_B1ms` | Block costly misconfigurations for everyone, including admins |
| **How much** | Cost Management | `Monthly-Lab-Budget`: $50 per month, **Actual 80%** and **Forecasted 100%** email alerts | Early warning on spend, which is both a cost and a security signal |

---

## How the controls work

Azure Resource Manager checks **RBAC first**, then **Policy**. That's why two different errors appear in the tests.

```mermaid
sequenceDiagram
    actor JD as Junior Developer
    actor Owner as Admin (Owner)
    participant ARM as Azure Resource Manager
    participant RBAC as RBAC
    participant POL as Azure Policy

    Note over JD,POL: Test 1: Can a read-only user create a resource?
    JD->>ARM: Create storage account
    ARM->>RBAC: Does this user have write permission?
    RBAC-->>ARM: No (Reader)
    ARM-->>JD: AuthorizationFailed

    Note over JD,POL: Test 2: Can the Owner deploy an oversized VM?
    Owner->>ARM: Create VM (Standard_D2s_v3)
    ARM->>RBAC: Does this user have write permission?
    RBAC-->>ARM: Yes (Owner)
    ARM->>POL: Is this VM size allowed?
    POL-->>ARM: No (Deny effect)
    ARM-->>Owner: RequestDisallowedByPolicy
```

### RBAC vs. Azure Policy

| | **RBAC** | **Azure Policy** |
|---|---|---|
| Controls | **Who** can act | **What** can be deployed |
| Based on | Identity and role | Resource configuration |
| Applies to the Owner? | No. The Owner has every permission. | **Yes.** A Deny effect blocks everyone. |
| Error code | `AuthorizationFailed` | `RequestDisallowedByPolicy` |

### What a budget does and doesn't do

| ✅ Does | ❌ Doesn't |
|---|---|
| Watches spend against $50 per month | Stop, pause or delete resources |
| Emails at 80% actual spend ($40) | Prevent new deployments |
| Emails when spend is **forecast** to go over $50 | Take any action without a person or automation |
| Resets every billing month | |

A budget is a **smoke detector, not a sprinkler**. A sudden spike can also mean a **compromised account** running crypto miners, which makes cost alerts security alerts too.

---

## Results and evidence

| Test | Expected | Result |
|---|---|---|
| Junior Developer creates a storage account | Denied | ✅ `AuthorizationFailed` |
| Owner deploys `Standard_D2s_v3` | Blocked | ✅ `RequestDisallowedByPolicy`, naming `Restrict-VM-Sizes` |
| Owner deploys `Standard_B1s` | Passes validation | ⚠️ Size not available in the region on my subscription (see note) |
| Budget alerts configured | 80% Actual and 100% Forecasted | ✅ Configured |

**Error returned to the Junior Developer:**
```text
Error code: AuthorizationFailed
The client 'junior-dev-<name>@<tenant>.onmicrosoft.com' with object id '<redacted>'
does not have authorization to perform action 'Microsoft.Resources/deployments/validate/action'
over scope '/subscriptions/<redacted>/resourceGroups/rg-lab05-gov-<name>/...'
```

**Error returned to the Owner:**
```text
Error code: RequestDisallowedByPolicy
Resource 'vm-policy-test' was disallowed by policy. Policy(s): Restrict-VM-Sizes
```

> **Note:** The "allowed size" test couldn't finish because `Standard_B1s` had no capacity in the region on my Azure for Students subscription. The Deny test confirms the policy is enforced.

### Screenshots
<!-- Add your screenshots to docs/screenshots/ and blur subscription IDs, object IDs, tenant domain and email first. -->

| Reader role assigned | Access denied |
|---|---|
| ![Reader role](docs/screenshots/01-reader-role.png) | ![AuthorizationFailed](docs/screenshots/02-authorization-failed.png) |

| Policy assignment | Policy blocked VM |
|---|---|
| ![Policy](docs/screenshots/03-policy-assignment.png) | ![RequestDisallowedByPolicy](docs/screenshots/04-policy-denied.png) |

| Budget and alerts |
|---|
| ![Budget](docs/screenshots/05-budget-alerts.png) |

---

## NIST CSF 2.0 mapping

The NIST Cybersecurity Framework 2.0 (2024) has **six** functions. Version 2.0 added **Govern**, which is what this project is about.

```mermaid
flowchart LR
    GV["GOVERN<br/>Set roles, rules<br/>and spending limits"]
    ID["IDENTIFY<br/>Create and know<br/>every identity"]
    PR["PROTECT<br/>RBAC Reader +<br/>VM size Deny policy"]
    DE["DETECT<br/>Budget alerts at<br/>80% and 100%"]
    RS["RESPOND<br/>Investigate when<br/>an alert fires"]
    RC["RECOVER<br/>Clean up to a<br/>known good state"]

    GV --> ID --> PR --> DE --> RS --> RC
```

| Function | In this project |
|---|---|
| **Govern** | Deciding who gets which role, which VM sizes are allowed, and what spend is acceptable |
| **Identify** | Creating the Junior Developer identity in Entra ID before granting any access |
| **Protect** | Reader role (least privilege) and the Deny policy on VM sizes |
| **Detect** | Actual and Forecasted budget alerts |
| **Respond** | Investigating an alert email, for example with Cost analysis |
| **Recover** | Clean-up: deleting the test user and resources to return to a known good state |

---

## Replicate it

**Prerequisites:** an Azure subscription where you're Owner, permission to create users in Entra ID, and a private or incognito browser window.

### Option A: Azure portal (about 45–60 minutes)

<details>
<summary><b>1. Create the resource group</b></summary>

Resource groups → **+ Create** → name `rg-lab05-gov-<name>` → region **East US** → **Review + create**.
</details>

<details>
<summary><b>2. Create the user and assign Reader</b></summary>

1. **Microsoft Entra ID → Users → + New user → Create new user**
   - User principal name: `junior-dev-<name>`
   - Display name: `Junior Developer`
   - Set your own password. Assign **no** directory roles.
2. Resource group → **Access control (IAM) → + Add → Add role assignment**
   - Role: **Reader** → Members: **Junior Developer** → **Review + assign**
</details>

<details>
<summary><b>3. Assign the policy</b> (do this early, because it takes 10–30 minutes to take effect)</summary>

**Policy → Assignments → Assign policy**
- Scope: your resource group
- Definition: `Allowed virtual machine size SKUs`
- Assignment name: `Restrict-VM-Sizes`
- Parameters: `Standard_B1s`, `Standard_B1ms`
</details>

<details>
<summary><b>4. Test RBAC</b></summary>

In an incognito window, sign in as the Junior Developer → open the resource group → **+ Create → Storage account → Review + create**.
**Expected:** `AuthorizationFailed`
</details>

<details>
<summary><b>5. Test the policy</b></summary>

As the Owner: resource group → **+ Create → Virtual machine** → size `Standard_D2s_v3` → **Review + create**.
**Expected:** `RequestDisallowedByPolicy`
⚠️ Only click **Review + create**, never **Create**. No VM is needed.
</details>

<details>
<summary><b>6. Create the budget</b></summary>

Resource group → **Cost Management → Budgets → + Add**
- Name `Monthly-Lab-Budget`, reset period **Billing month**, amount **$50**
- Alerts: **Actual 80%** and **Forecasted 100%** → your email
</details>

### Option B: Terraform (about 2 minutes to deploy)

The whole setup is defined as code in [`terraform/main.tf`](terraform/main.tf).

```bash
az login
cd terraform
terraform init
terraform plan  -var="name=<yourname>" -var="alert_email=<you@example.com>" -var="subscription_id=<sub-id>"
terraform apply -var="name=<yourname>" -var="alert_email=<you@example.com>" -var="subscription_id=<sub-id>"

# Password for the test user (for the RBAC test)
terraform output -raw junior_dev_password
```

| Resource | Terraform type |
|---|---|
| Resource group | `azurerm_resource_group` |
| Test user | `azuread_user` |
| Reader assignment | `azurerm_role_assignment` |
| VM size policy | `azurerm_resource_group_policy_assignment` |
| Budget and alerts | `azurerm_consumption_budget_resource_group` |

> 🔒 The test user's password is stored in Terraform state. `.gitignore` excludes state files, so never commit them.

---

## Verification checklist

- [ ] `Junior Developer` exists in Entra ID with **0** directory roles
- [ ] Resource group IAM shows `Junior Developer` → **Reader** → scope *This resource*
- [ ] Incognito test returns `AuthorizationFailed`
- [ ] `Restrict-VM-Sizes` is assigned to the resource group
- [ ] A `Standard_D2s_v3` VM returns `RequestDisallowedByPolicy`
- [ ] `Monthly-Lab-Budget` shows $50 with 80% Actual and 100% Forecasted alerts

---

## Clean-up

**Portal:** delete the resource group (this removes the role and policy assignments) → delete `Junior Developer` from Entra ID → check that the budget is gone under **Cost Management → Budgets**.

**Terraform:**
```bash
terraform destroy -var="name=<yourname>" -var="alert_email=<you@example.com>" -var="subscription_id=<sub-id>"
```

Unused identities increase the attack surface, so clean-up is part of the security work.

---

## What I'd do in production

| Lab | Production |
|---|---|
| A single policy assignment | A **policy initiative** (allowed sizes + allowed regions + required `CostCenter` tag + Audit policies) |
| Scoped to one resource group | Assigned at the **management group** so it applies to every subscription |
| Built-in Reader role | **Custom roles** and **PIM** (just-in-time admin access) where needed |
| Email-only budget alert | **Action Group** → Logic App or Function that tags, scales down or opens a ticket |
| Deployed by hand or locally | **Terraform via GitHub Actions** with OIDC, `plan` on pull requests, and Checkov scanning |
| Checked by hand | **Defender for Cloud** regulatory compliance dashboard against NIST |

---

## Lessons learned

1. **RBAC and Policy solve different problems.** RBAC limits *who* can act. Policy limits *what* anyone can deploy. Owner rights don't get past a Deny policy, but an Owner *can* remove or exempt one, so policy changes need to be watched too.
2. **Policy takes time to take effect.** A new assignment can take 10–30 minutes, so I assigned it early and ran other tests while I waited.
3. **A budget alerts, it doesn't enforce.** Real protection needs automation behind the alert.
4. **Test both directions.** A control isn't trusted until it blocks what it should and allows what it should.
5. **Use separate test identities.** Testing as a low-privilege user in a separate browser session prevents false passes caused by your own admin rights.

---

## Repository structure

```text
.
├── README.md
├── .gitignore
├── terraform/
│   ├── main.tf
│   └── terraform.tfvars.example
└── docs/
    └── screenshots/
```
