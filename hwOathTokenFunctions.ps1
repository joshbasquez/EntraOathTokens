# Entra hardware Oath Token Functions
# Josh Basquez - josh@m365mail.com
# github.com/joshbasquez/EntraOathTokens
# 
#  script contains examples for authentication to entra
# and the configuration of entra hardware oath tokens
# for user MFA.
#
# Use script at your own risk. Script is for information purposes only. no warranties expressed or implied.
#
# NOTE: DO NOT RUN the ps1 file. Instead the individual blocks should be used to first authenticate, then 
# to perform the desired functions.
# 
# this example uses delegated permissions, and requires an
# interactive admin login (via browser) to delegate permissions
# to the app registration


<# Pre-requisites

# App Registration Requirements
- Public client flows enabled (for delegated deviceCodes vs secret/certificate)
    (Entra -> App Registrations -> myAppName -> Authentication -> Settings -> Public client flows)

# Permissions to READ TOKENS
- app permissions graphAPI \ delegated \ AuthenticationMethod.Read.All
- user permissions Global Admin \ Priv Auth Admin \ Auth Admin

# Permissions to CREATE / Assign / Activate Tokens
- Policy.ReadWrite.AuthenticationMethod
- UserAuthenticationMethod.ReadWrite.All

# Permissions to ENABLE hardwareOath Method
- Policy.ReadWrite.AuthenticationMethod
- Delegating user needs: GA, Security Administrator, or Authentication Policy Administrator
- enable for all users or targeted group(s)

# Permissions to REMOVE hardwareOath assignment
- UserAuthenticationMethod.ReadWrite.All
- Delegating user needs: Authentication Administrator, Security Administrator, or GA

#>

# ============================
# CONFIGURATION
# ============================
$tenantId = ""
$clientId = ""
$graphBase = "https://graph.microsoft.com"
$loginBase = "https://login.microsoftonline.com"


# Use .default OR specific scopes (recommended for delegated)
$scope = "$graphBase/.default"
# Example alternative:
# $scope = "User.Read Mail.Read"

# OAuth endpoints
$deviceCodeEndpoint = "$loginBase/$tenantId/oauth2/v2.0/devicecode"
$tokenEndpoint      = "$loginBase/$tenantId/oauth2/v2.0/token"

# REQUEST DEVICE CODE
$deviceCodeRequestBody = @{
    client_id = $clientId
    scope     = $scope
}

$deviceCodeResponse = Invoke-RestMethod `
    -Method POST `
    -Uri $deviceCodeEndpoint `
    -Body $deviceCodeRequestBody `
    -ContentType "application/x-www-form-urlencoded"

# Display instructions to user
Write-Host ""
Write-Host "===================================" -ForegroundColor Cyan
Write-Host "DEVICE CODE AUTHENTICATION REQUIRED"
Write-Host "===================================" -ForegroundColor Cyan
Write-Host "Go to: $($deviceCodeResponse.verification_uri)"
Write-Host "Enter code: $($deviceCodeResponse.user_code)"
Write-Host ""

# Optional: auto-open browser
#Start-Process $deviceCodeResponse.verification_uri

# POLL FOR TOKEN

$tokenRequestBody = @{
    grant_type  = "urn:ietf:params:oauth:grant-type:device_code"
    client_id   = $clientId
    device_code = $deviceCodeResponse.device_code
}

$accessToken = $null

while (-not $accessToken) {
    Start-Sleep -Seconds $deviceCodeResponse.interval

    try {
        $tokenResponse = Invoke-RestMethod `
            -Method POST `
            -Uri $tokenEndpoint `
            -Body $tokenRequestBody `
            -ContentType "application/x-www-form-urlencoded" `
            -ErrorAction Stop

        $accessToken = $tokenResponse.access_token
    }
    catch {
        $errorDetails = $_.ErrorDetails.Message | ConvertFrom-Json

        if ($errorDetails.error -in @("authorization_pending", "slow_down")) {
            Write-Host "Waiting for user authentication..." -ForegroundColor Yellow
            continue
        }
        elseif ($errorDetails.error -eq "expired_token") {
            throw "Device code expired. Restart authentication."
        }
        else {
            throw "Token request failed: $($errorDetails.error_description)"
        }
    }
}

Write-Host "Authentication successful!" -ForegroundColor Green
# BUILD GRAPH HEADER
$graphHeaders = @{
    Authorization = "Bearer $accessToken"
    "Content-Type" = "application/json"
}


# Login Complete
############################################################################



############################################################################
# script begin

# ============================
# Enable hwOath Tokens in the Tenant
# ============================

$uri = "$graphBase/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/hardwareOath"
$body = @{
    "@odata.type" = "#microsoft.graph.hardwareOathAuthenticationMethodConfiguration"
    state         = "enabled"
} | ConvertTo-Json -Depth 5
Invoke-RestMethod `
    -Method PATCH `
    -Uri $uri `
    -Headers $graphHeaders `
    -Body $body `
    -ErrorAction Stop
Write-Host "Hardware OATH tokens enabled."


# ============================
# verify hwOath Tokens enabled in the Tenant
# ============================


$uri = "$graphBase/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/hardwareOath"
$response = Invoke-RestMethod `
    -Method GET `
    -Uri $uri `
    -Headers $graphHeaders
$response | Format-List

# ============================
# Get ALL hw Oath TOKENS
# ============================
<#
$uri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices"
$response = Invoke-RestMethod `
    -Method GET `
    -Uri $uri `
    -Headers $graphHeaders
# Output results
$response.value | Select-Object id, serialNumber, manufacturer, model, status | Format-Table -AutoSize
#>

# Query tokens with pagination
$uri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices"
$allTokens = @()
do {
    $response = Invoke-RestMethod `
        -Method GET `
        -Uri $uri `
        -Headers $graphHeaders
    $allTokens += $response.value
    $uri = $response.'@odata.nextLink'
} while ($uri)

$allTokens | Select-Object id, serialNumber, manufacturer, model, status

<# example tokens:
$json = '{
  "@odata.context": "https://graph.microsoft.com/beta/$metadata#directory/authenticationMethodDevices/hardwareOathDevices",
  "value": [
    {
      "id": "1a2b3c4d-0001",
      "serialNumber": "FTK00012345",
      "manufacturer": "Feitian",
      "model": "c200",
      "status": "enabled",
      "assignedUserId": "d1e2f3a4-1001",
      "timeIntervalInSeconds": 30
    },
    {
      "id": "1a2b3c4d-0002",
      "serialNumber": "FTK00012346",
      "manufacturer": "Feitian",
      "model": "c200",
      "status": "enabled",
      "assignedUserId": "d1e2f3a4-1002",
      "timeIntervalInSeconds": 30
    },
    {
      "id": "1a2b3c4d-0003",
      "serialNumber": "FTK00012347",
      "manufacturer": "Feitian",
      "model": "OTP-Display",
      "status": "disabled",
      "assignedUserId": null,
      "timeIntervalInSeconds": 30
    },
    {
      "id": "1a2b3c4d-0004",
      "serialNumber": "FTK00012348",
      "manufacturer": "SafeNet",
      "model": "eToken PASS",
      "status": "enabled",
      "assignedUserId": "d1e2f3a4-1003",
      "timeIntervalInSeconds": 60
    }    
  ]
}'

$sampleTokens = $json | convertfrom-json

$sampleTokens.Value | ft

#>


# ==================
# Get unassigned tokens
# ==================

$uri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices?`$filter=assignedUserId eq null"

$response = Invoke-RestMethod `
    -Method GET `
    -Uri $uri `
    -Headers $graphHeaders

$response.value | Select-Object id, serialNumber, manufacturer, model, status



# ==================
# Stage new hardare Oath Token without Assigning
# ==================

# Existing auth header
# $graphHeaders = @{ Authorization = "Bearer $accessToken"; "Content-Type" = "application/json" }

$createUri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices"

$createBody = @{
    serialNumber          = "GALT11420104"
    manufacturer          = "Thales"
    model                 = "OTP 110 Token"
    secretKey             = "xxxx"
    timeIntervalInSeconds = 30
    hashFunction          = "hmacsha1"
} | ConvertTo-Json

$createdToken = Invoke-RestMethod `
    -Method POST `
    -Uri $createUri `
    -Headers $graphHeaders `
    -Body $createBody

$createdToken | Format-List

# After creation, the returned object includes the token id, `
# which you then use for assignment. How to manage OATH tokens `
# in Microsoft Entra ID (Preview) shows the response including `
# the token ID and assignment state.


# ===============================
# Create and Assign in Same Call
# ===============================

$createAndAssignUri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices"

$createAndAssignBody = @{
    serialNumber          = "GALT11420105"
    manufacturer          = "Thales"
    model                 = "OTP 110 Token"
    secretKey             = "xxxx"
    timeIntervalInSeconds = 30
    hashFunction          = "hmacsha1"
    assignTo              = @{
        id = "2bb7e960-eb57-4f8c-9bce-ae0bf9662df9"
    }
} | ConvertTo-Json -Depth 5

$createdAndAssignToken = Invoke-RestMethod `
    -Method POST `
    -Uri $createAndAssignUri `
    -Headers $graphHeaders `
    -Body $createAndAssignBody

$createdAndAssignToken | Format-List


# ===============================
# Assign Only an Existing Token 
# ===============================

$userId   = ""
$deviceId = ""
$uri = "$graphBase/beta/users/$userId/authentication/hardwareOathMethods"
$body = @{
    device = @{
        id = $deviceId
    }
} | ConvertTo-Json -Depth 5
$response = Invoke-RestMethod `
    -Method POST `
    -Uri $uri `
    -Headers $graphHeaders `
    -Body $body `
    -ErrorAction Stop
# Output result
$response | Format-List

# ==============================
# Activate existing assigned token
# ==============================

$userId   = "xxxx"
# MethodId:
# GET /users/{id}/authentication/hardwareOathMethods
$methodId = "xxxx"
# Current OTP from the hardware token
$verificationCode = "123456"

$uri = "$graphBase/beta/users/$userId/authentication/hardwareOathMethods/$methodId/activate"
$body = @{
    verificationCode = $verificationCode
} | ConvertTo-Json

$response = Invoke-RestMethod `
    -Method POST `
    -Uri $uri `
    -Headers $graphHeaders `
    -Body $body `
    -ErrorAction Stop

Write-Host "Token activation successful"


# ==============================
# Unassign an assigned Token
# ==============================

$userId   = "00aa00aa-bb11-cc22-dd33-44ee44ee44ee"

$Uri = "$graphBase/beta/users/$UserId/authentication/hardwareOathMethods"
$response = Invoke-RestMethod -Uri $Uri -Headers $Headers -Method GET
# output user's assigned oathMethods
$response.value | ft
# Get MethodID
$methodID = read-host "Enter user's methodID to be removed"
# Use DELETE /users/{id}/authentication/hardwareOathMethods/{methodId}
$Uri = "$graphBase/beta/users/$UserId/authentication/hardwareOathMethods/$methodID"
write-host "removing $methodID for user $userID..." -NoNewline
$response = Invoke-RestMethod -Uri $Uri -Headers $Headers -Method DELETE
write-host "DONE" -ForegroundColor Yellow


# ==============================
# Delete a hwOath Token from the Tenant
# ==============================

# Query tokens (with pagination)
$uri = "$graphBase/beta/directory/authenticationMethodDevices/hardwareOathDevices"
$allTokens = @()
do {
    $response = Invoke-RestMethod `
        -Method GET `
        -Uri $uri `
        -Headers $graphHeaders
    $allTokens += $response.value
    $uri = $response.'@odata.nextLink'
} while ($uri)

$allTokens | ft

$deviceID = read-host "Enter id of device to remove"
write-host "removing $deviceID from the tenant..." -NoNewline
$Uri = "$graphBase/directory/authenticationMethodDevices/hardwareOathDevices/$deviceID"
$response = Invoke-RestMethod -Uri $Uri -Headers $Headers -Method DELETE
write-host "DONE" -ForegroundColor Yellow
