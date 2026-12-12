#Requires -Version 7.0

<#
.NOTES
    Author: Vyacheslav Yanin
    Version: 1.0.2
#>

param (
    [Parameter(
        Mandatory = $true,
        Position = 0,
        HelpMessage = "Name of file with CVE"
    )]
    [string]$cveFileName
)

function Extract-CVE-Ids {
    $cveItems = Get-Content $cveFileName | ForEach-Object {
        if ($_ -match '(https?://\S*cve-(\d{4}-\d+))') {
            [PSCustomObject]@{
                CVE = "CVE-$($matches[2])"
                Url = $matches[1]
            }
        }
    } | Where-Object { $_ } | Sort-Object CVE -Unique

    Write-Host "Extract $($cveItems.Count) CVEs, I'm starting a request to NVD..."
    return $cveItems
}

function Group-By-CWE {
    param (
        [PSCustomObject[]]$cveItems
    )
    $results = @()
    $headers = @{}

    foreach ($item in $cveItems) {
        $id = $item.CVE
        $url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$id"
        try {
            $resp = Invoke-RestMethod -Uri $url -Headers $headers -TimeoutSec 30
            $cve = $resp.vulnerabilities[0].cve
            if (-not $cve) { throw "Empty answer" }

            $cwes = @()
            if ($cve.weaknesses) {
                foreach ($w in $cve.weaknesses) {
                    foreach ($desc in $w.description) {
                        if ($desc.value -and $desc.value -ne 'NVD-CWE-Other' -and $desc.value -ne 'NVD-CWE-noinfo') {
                            $cwes += $desc.value
                        }
                    }
                }
            }
            if ($cwes.Count -eq 0) { $cwes = @("CWE is not defined") }

            foreach ($cwe in ($cwes | Select-Object -Unique)) {
                $results += [PSCustomObject]@{
                    CVE = $id
                    CWE = $cwe
                    Url = $item.Url
                }
            }
            Write-Host "  $id -> $($cwes -join ', ')"
        } catch {
            Write-Warning "Request error $id : $($_.Exception.Message)"
        }
        Start-Sleep -Seconds 6
    }

    return $results
}

function Add-File {
    param (
        [PSCustomObject[]]$results
    )

    $dir = Split-Path -Path $cveFileName -Parent
    $base = [System.IO.Path]::GetFileNameWithoutExtension($cveFileName)
    $ext = [System.IO.Path]::GetExtension($cveFileName)
    if ([string]::IsNullOrEmpty($dir)) { $dir = "." }

    $outFile = Join-Path -Path $dir -ChildPath "$base.groupByCWE$ext"

    $outputLines = @()
    $n = 1

    $results | Group-Object CWE | Sort-Object Name | ForEach-Object {
        $outputLines += ""
        $outputLines += "$($_.Name)"
        foreach ($item in $_.Group) {
            $outputLines += "$n. $($item.Url)"
            $n++
        }
    }

    $outputLines | Set-Content -Path $outFile -Encoding UTF8

    Write-Host "File $outFile created with grouping results."
}

function Start-Script {
    if (-not (Test-Path $cveFileName)) {
        Write-Error "File $cveFileName not found"
        exit 1
    }

    $cveItems = Extract-CVE-Ids

    $resultOfGrouping = Group-By-CWE -cveItems $cveItems

    Add-File -results $resultOfGrouping
}

if ($MyInvocation.InvocationName -ne '.') {
    Start-Script
}