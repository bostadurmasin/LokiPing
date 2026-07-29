# =====================================================================
# LokiPing Network Scanner v5.1
# SCRIPT FILE: LokiPing.ps1
# =====================================================================

# =====================================================================
# 1. ORTAM, UTF-8 VE GÜVENLİK (WINRM) AYARLARI
# =====================================================================
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
Set-ExecutionPolicy Bypass -Scope Process -Force

# --- AKILLI WINRM VE TRUSTEDHOSTS OTO-YAPILANDIRMA MOTORU ---
try {
    # 1. WSMan sürücüsü yoksa veya WinRM hiç kurulmamışsa zorla yapılandır
    if (-not (Test-Path "WSMan:\localhost\Client\TrustedHosts" -ErrorAction SilentlyContinue)) {
        Invoke-Expression "winrm quickconfig -quiet" | Out-Null
        Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue | Out-Null
    }
    
    # 2. Servis kapalıysa başlat
    $winrmSvc = Get-Service WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc -and $winrmSvc.Status -ne 'Running') {
        Start-Service WinRM -ErrorAction SilentlyContinue
    }
    
    # 3. Sürücü artık hazır! TrustedHosts içerisinde IP izinleri yoksa (*) olarak ayarla
    $TrustedHosts = Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue
    if ($TrustedHosts -and $TrustedHosts.Value -notmatch "\*") {
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force -ErrorAction SilentlyContinue
        Restart-Service WinRM -ErrorAction SilentlyContinue
    }
} catch {}
# -------------------------------------------------------------

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# WinRM / WSMan Otomatik Yeniden Bağlanma Sınırlaması
$Global:PSSessionOption = New-PSSessionOption -CancelTimeout 5000

# Advanced IP Scanner Tarzı Layer 2 ARP MAC Adresi Çözücü (SendARP API)
if (-not ([System.Management.Automation.PSTypeName]'IpHlpApi').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Net;

public class IpHlpApi {
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    public static extern int SendARP(uint DestIP, uint SrcIP, byte[] pMacAddr, ref int PhyAddrLen);

    public static string GetMac(string ipAddress) {
        try {
            IPAddress parsedIP;
            if (!IPAddress.TryParse(ipAddress, out parsedIP)) return null;
            byte[] macAddr = new byte[6];
            int len = macAddr.Length;
            uint destIP = BitConverter.ToUInt32(parsedIP.GetAddressBytes(), 0);
            int res = SendARP(destIP, 0, macAddr, ref len);
            if (res == 0 && len == 6) {
                return string.Format("{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                    macAddr[0], macAddr[1], macAddr[2], macAddr[3], macAddr[4], macAddr[5]);
            }
        } catch {}
        return null;
    }
}
"@
}

# =====================================================================
# 5. YARDIMCI FONKSİYONLAR 
# (Update-UI fonksiyonunu yukarı taşıyoruz ki LLDP motoru tanıyabilsin)
# =====================================================================
function Update-UI {
    [System.Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
}

# =====================================================================
# 2. EMBEDDED PSDISCOVERYPROTOCOL MODÜLÜ (ESKİ KUSURSUZ MOTOR)
# =====================================================================
#region classes
class DiscoveryProtocolPacket {
    [string]$MachineName
    [datetime]$TimeCreated
    [int]$FragmentSize
    [byte[]]$Fragment
    [int]$MiniportIfIndex
    [string]$Connection
    [string]$Interface

    DiscoveryProtocolPacket([PSCustomObject]$WinEvent) {
        $this.MachineName = $WinEvent.MachineName
        $this.TimeCreated = $WinEvent.TimeCreated
        $this.FragmentSize = $WinEvent.FragmentSize
        $this.Fragment = $WinEvent.Fragment
        $this.MiniportIfIndex = $WinEvent.MiniportIfIndex
        $this.Connection = $WinEvent.Connection
        $this.Interface = $WinEvent.Interface

        Add-Member -InputObject $this -MemberType ScriptProperty -Name IsDiscoveryProtocolPacket -Value {
            if (
                [UInt16]0x2000 -eq [BitConverter]::ToUInt16($this.Fragment[21..20], 0) -or
                [UInt16]0x88CC -eq [BitConverter]::ToUInt16($this.Fragment[13..12], 0)
            ) { return [bool]$true } else { return [bool]$false }
        }

        Add-Member -InputObject $this -MemberType ScriptProperty -Name DiscoveryProtocolType -Value {
            if ([UInt16]0x2000 -eq [BitConverter]::ToUInt16($this.Fragment[21..20], 0)) {
                return [string]'CDP'
            }
            elseif ([UInt16]0x88CC -eq [BitConverter]::ToUInt16($this.Fragment[13..12], 0)) {
                return [string]'LLDP'
            }
            else {
                return [string]::Empty
            }
        }

        Add-Member -InputObject $this -MemberType ScriptProperty -Name SourceAddress -Value {
            [PhysicalAddress]::new($this.Fragment[6..11]).ToString()
        }
    }
}
#endregion

#region function Invoke-DiscoveryProtocolCapture
function Invoke-DiscoveryProtocolCapture {
    [CmdletBinding(DefaultParametersetName = 'LocalCapture')]
    [OutputType('DiscoveryProtocolPacket')]
    [Alias('Capture-CDPPacket', 'Capture-LLDPPacket')]
    param(
        [Parameter(ParameterSetName = 'RemoteCapture', Mandatory = $false, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('CN', 'Computer')]
        [String[]]$ComputerName = $env:COMPUTERNAME,

        [Parameter(ParameterSetName = 'LocalCapture', Position = 0)]
        [Parameter(ParameterSetName = 'RemoteCapture', Position = 1)]
        [Int16]$Duration = $(if ($Type -eq 'LLDP') { 32 } else { 62 }),

        [Parameter(ParameterSetName = 'LocalCapture', Position = 1)]
        [Parameter(ParameterSetName = 'RemoteCapture', Position = 2)]
        [ValidateSet('CDP', 'LLDP')]
        [String]$Type,

        [Parameter(ParameterSetName = 'RemoteCapture')]
        [ValidateNotNull()]
        [System.Management.Automation.Credential()]
        [PSCredential]$Credential = [System.Management.Automation.PSCredential]::Empty,

        [Parameter()]
        [switch]$NoCleanup,

        [Parameter()]
        [switch]$Force
    )

    begin {
        if ($PSCmdlet.ParameterSetName -eq 'LocalCapture') {
            $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $Principal = New-Object Security.Principal.WindowsPrincipal $Identity
            if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
                throw 'Invoke-DiscoveryProtocolCapture requires elevation. Please run PowerShell as administrator.'
            }
        }

        if ($MyInvocation.InvocationName -ne $MyInvocation.MyCommand) {
            if ($MyInvocation.InvocationName -eq 'Capture-CDPPacket') { $Type = 'CDP' }
            if ($MyInvocation.InvocationName -eq 'Capture-LLDPPacket') { $Type = 'LLDP' }
            $Warning = '{0} has been deprecated, please use {1}' -f $MyInvocation.InvocationName, $MyInvocation.MyCommand
            Write-Warning $Warning
        }
    }

    process {
        foreach ($Computer in $ComputerName) {
            Write-Verbose "ParameterSetName: $($PSCmdlet.ParameterSetName)"
            Write-Verbose "TargetComputer: $Computer"

            if ($PSCmdlet.ParameterSetName -eq 'LocalCapture') {
                $CimSession = @{}
                $PSSession = @{}
            }
            else {
                $PSCredential = @{}
                if ($PSBoundParameters.ContainsKey('Credential')) {
                    $PSCredential.Add('Credential', $Credential)
                }

                try {
                    $CimSession = @{
                        CimSession = New-CimSession -ComputerName $Computer -ErrorAction Stop @PSCredential
                    }
                }
                catch [Microsoft.Management.Infrastructure.CimException] {
                    if ($_.CategoryInfo.Category -eq 'PermissionDenied') {
                        Write-Warning "Access Denied on $Computer. You can try to connect using -Credential."
                    }
                    elseif ($_.CategoryInfo.Category -eq 'ConnectionError') {
                        Write-Warning "Unable to create CimSession. Please make sure WinRM and PSRemoting is enabled on $Computer."
                    }
                    else {
                        Write-Error -ErrorRecord $_
                    }
                    continue
                }
                catch {
                    Write-Error -ErrorRecord $_
                    continue
                }

                try {
                    $PSSession = @{
                        Session = New-PSSession -ComputerName $Computer -ErrorAction Stop @PSCredential
                    }
                }
                catch [System.Management.Automation.Remoting.PSRemotingTransportException] {
                    if ($_.Exception.ErrorCode -eq 5) {
                        Write-Warning "Access Denied on $Computer. You can try to connect using -Credential."
                    }
                    elseif ($_.Exception.ErrorCode -eq -2144108526) {
                        Write-Warning "Unable to create CimSession. Please make sure WinRM and PSRemoting is enabled on $Computer."
                    }
                    else {
                        Write-Error -ErrorRecord $_
                    }
                    continue
                }
                catch {
                    Write-Error -ErrorRecord $_
                    continue
                }
            }

            $ETLFilePath = Invoke-Command @PSSession -ScriptBlock {
                $TempFile = New-TemporaryFile
                $ETLFile = Rename-Item -Path $TempFile.FullName -NewName $TempFile.FullName.Replace('.tmp', '.etl') -PassThru
                $ETLFile.FullName
            }

            Write-Verbose "ETLFilePath: $ETLFilePath"

            $Adapters = Get-NetAdapter @CimSession |
            Where-Object { $_.Status -eq 'Up' -and $_.InterfaceType -eq 6 } |
            Select-Object Name, MacAddress, InterfaceDescription, InterfaceIndex

            if ($Adapters) {
                $MACAddresses = $Adapters.MacAddress.ForEach({ [PhysicalAddress]::Parse($_).ToString() })
                $SessionName = 'Capture-{0}' -f (Get-Date).ToString('s')

                if ($Force.IsPresent) {
                    Get-NetEventSession @CimSession | ForEach-Object {
                        if ($_.SessionStatus -eq 'Running') {
                            $_ | Stop-NetEventSession @CimSession
                        }
                        $_ | Remove-NetEventSession @CimSession
                    }
                }

                try {
                    New-NetEventSession -Name $SessionName -LocalFilePath $ETLFilePath -CaptureMode SaveToFile @CimSession -ErrorAction Stop | Out-Null
                }
                catch [Microsoft.Management.Infrastructure.CimException] {
                    if ($_.Exception.NativeErrorCode -eq 'AlreadyExists') {
                        $Message = "Another NetEventSession already exists. Run Invoke-DiscoveryProtocolCapture with -Force switch to remove existing NetEventSessions."
                        Write-Error -Message $Message
                    }
                    else {
                        Write-Error -ErrorRecord $_
                    }
                    continue
                }

                $LinkLayerAddress = switch ($Type) {
                    'CDP' { '01-00-0c-cc-cc-cc' }
                    'LLDP' { '01-80-c2-00-00-0e', '01-80-c2-00-00-03', '01-80-c2-00-00-00' }
                    Default { '01-00-0c-cc-cc-cc', '01-80-c2-00-00-0e', '01-80-c2-00-00-03', '01-80-c2-00-00-00' }
                }

                $PacketCaptureParams = @{
                    SessionName      = $SessionName
                    TruncationLength = 0
                    CaptureType      = 'Physical'
                    LinkLayerAddress = $LinkLayerAddress
                }

                Add-NetEventPacketCaptureProvider @PacketCaptureParams @CimSession | Out-Null

                foreach ($Adapter in $Adapters) {
                    Add-NetEventNetworkAdapter -Name $Adapter.Name -PromiscuousMode $True @CimSession | Out-Null
                }

                Start-NetEventSession -Name $SessionName @CimSession

                $Seconds = $Duration
                $End = (Get-Date).AddSeconds($Seconds)
                while ($End -gt (Get-Date)) {
                    if ($script:CancelScan) { break }
					$SecondsLeft = $End.Subtract((Get-Date)).TotalSeconds
                    $Percent = ($Seconds - $SecondsLeft) / $Seconds * 100
                    Write-Progress -Activity "Discovery Protocol Packet Capture" -Status "Capturing on $Computer..." -SecondsRemaining $SecondsLeft -PercentComplete $Percent
                    try { Update-UI } catch {} # UI donmasını engelleyen tek kritik satır
                    [System.Threading.Thread]::Sleep(500)
                }

                Stop-NetEventSession -Name $SessionName @CimSession

                $Events = Invoke-Command @PSSession -ScriptBlock {
                    param(
                        $ETLFilePath
                    )

                    try {
                        $Events = Get-WinEvent -Path $ETLFilePath -Oldest -FilterXPath "*[System[EventID=1001]]" -ErrorAction Stop
                    }
                    catch {
                        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                            Write-Error -ErrorRecord $_
                        }
                    }

                    [string[]]$XpathQueries = @(
                        "Event/EventData/Data[@Name='FragmentSize']"
                        "Event/EventData/Data[@Name='Fragment']"
                        "Event/EventData/Data[@Name='MiniportIfIndex']"
                    )

                    $PropertySelector = [System.Diagnostics.Eventing.Reader.EventLogPropertySelector]::new($XpathQueries)

                    foreach ($WinEvent in $Events) {
                        $EventData = $WinEvent | Select-Object MachineName, TimeCreated
                        $EventData | Add-Member -NotePropertyName FragmentSize -NotePropertyValue $null
                        $EventData | Add-Member -NotePropertyName Fragment -NotePropertyValue $null
                        $EventData | Add-Member -NotePropertyName MiniportIfIndex -NotePropertyValue $null
                        $EventData.FragmentSize, $EventData.Fragment, $EventData.MiniportIfIndex = $WinEvent.GetPropertyValues($PropertySelector)
                        $Adapter = @(Get-NetAdapter).Where({ $_.InterfaceIndex -eq $EventData.MiniportIfIndex })
                        $EventData | Add-Member -NotePropertyName Connection -NotePropertyValue $Adapter.Name
                        $EventData | Add-Member -NotePropertyName Interface -NotePropertyValue $Adapter.InterfaceDescription
                        $EventData
                    }
                } -ArgumentList $ETLFilePath

                $FoundPackets = $Events -as [DiscoveryProtocolPacket[]] | Where-Object {
                    $_.IsDiscoveryProtocolPacket -and $_.SourceAddress -notin $MACAddresses
                } | Group-Object MiniportIfIndex | ForEach-Object {
                    $_.Group | Select-Object -First 1
                }

                Remove-NetEventSession -Name $SessionName @CimSession

                if (-not $NoCleanup.IsPresent) {
                    Invoke-Command @PSSession -ScriptBlock {
                        param(
                            $ETLFilePath
                        )

                        Remove-Item -Path $ETLFilePath -Force
                    } -ArgumentList $ETLFilePath
                }

                if ($PSCmdlet.ParameterSetName -eq 'RemoteCapture') {
                    Remove-PSSession @PSSession
                    Remove-CimSession @CimSession
                }

                if ($FoundPackets) {
                    $FoundPackets
                }
                else {
                    Write-Warning "No discovery protocol packets captured on $Computer in $Seconds seconds."
                    return
                }
            }
            else {
                Write-Warning "Unable to find a connected wired adapter on $Computer."
                return
            }
        }
    }

    end {}
}
#endregion

#region function Get-DiscoveryProtocolData
function Get-DiscoveryProtocolData {
    [CmdletBinding()]
    [Alias('Parse-CDPPacket', 'Parse-LLDPPacket')]
    param(
        [Parameter(Position = 0,
            Mandatory = $true,
            ValueFromPipeline = $true,
            ValueFromPipelineByPropertyName = $true)]
        [DiscoveryProtocolPacket[]]
        $Packet
    )

    begin {
        if ($MyInvocation.InvocationName -ne $MyInvocation.MyCommand) {
            $Warning = '{0} has been deprecated, please use {1}' -f $MyInvocation.InvocationName, $MyInvocation.MyCommand
            Write-Warning $Warning
        }
    }

    process {
        foreach ($Item in $Packet) {
            switch ($Item.DiscoveryProtocolType) {
                'CDP' { $PacketData = ConvertFrom-CDPPacket -Packet $Item.Fragment }
                'LLDP' { $PacketData = ConvertFrom-LLDPPacket -Packet $Item.Fragment }
                Default { throw 'No valid CDP or LLDP found in $Packet' }
            }

            $PacketData | Add-Member -NotePropertyName Computer -NotePropertyValue $Item.MachineName
            $PacketData | Add-Member -NotePropertyName Connection -NotePropertyValue $Item.Connection
            $PacketData | Add-Member -NotePropertyName Interface -NotePropertyValue $Item.Interface
            $PacketData | Add-Member -NotePropertyName Type -NotePropertyValue $Item.DiscoveryProtocolType
            $PacketData
        }
    }

    end {}
}
#endregion

#region function ConvertFrom-CDPPacket
function ConvertFrom-CDPPacket {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory = $true)]
        [byte[]]$Packet
    )

    $Stream = New-Object System.IO.MemoryStream (, $Packet)
    $Reader = New-Object System.IO.BinaryReader $Stream

    $Destination = [PhysicalAddress]$Reader.ReadBytes(6)
    $Source = [PhysicalAddress]$Reader.ReadBytes(6)
    $Length = [System.BitConverter]::ToUInt16($Reader.ReadBytes(2)[1..0], 0)

    $null = $Reader.ReadBytes(6)

    $CDP = [System.BitConverter]::ToString($Reader.ReadBytes(2))
    $Version = $Reader.ReadByte()
    $TimeToLive = $Reader.ReadByte()

    $null = $Reader.ReadBytes(2)

    $Tlv = @{
        0x0001 = 'Device'
        0x0002 = 'IPAddress'
        0x0003 = 'Port'
        0x0006 = 'Model'
        0x000A = 'VLAN'
        0x0016 = 'Management'
    }

    $TypeString = 0x0001, 0x003, 0x006
    $TypeAddress = 0x0002, 0x0016
    $TypeInt = 0x000A

    $IPv4 = 0xCC
    $IPv6 = 0xAAAA0300000086DD

    $Properties = @{}

    Write-Verbose "Destination    : $Destination"
    Write-Verbose "Source         : $Source"
    Write-Verbose "Length         : $Length"
    Write-Verbose "Protocol ID    : $CDP"
    Write-Verbose "CDP Version    : $Version"
    Write-Verbose "Time To Live   : $TimeToLive seconds"
    Write-Verbose "----------------------------------------------------------------"

    while ($Reader.PeekChar() -ne -1) {
        $TlvType = [System.BitConverter]::ToUInt16($Reader.ReadBytes(2)[1..0], 0)
        $TlvLength = [System.BitConverter]::ToUInt16($Reader.ReadBytes(2)[1..0], 0)

        switch ($TlvType) {
            { $_ -in $TypeString } {
                $String = $Reader.ReadChars($TlvLength - 4) -join ''
                $Properties.Add($Tlv.Item([int]$TlvType), $String)
            }

            { $_ -in $TypeAddress } {
                $NumberOfAddresses = [System.BitConverter]::ToUInt32($Reader.ReadBytes(4)[3..0], 0)
                $Addresses = New-Object System.Collections.Generic.List[String]

                if ($NumberOfAddresses -gt 0) {
                    1..$NumberOfAddresses | ForEach-Object {
                        $ProtocolType = $Reader.ReadByte()
                        $ProtocolLength = $Reader.ReadByte()

                        if ($ProtocolLength -eq 1) {
                            $Protocol = $Reader.ReadByte()
                        }
                        else {
                            $Protocol = [System.BitConverter]::ToInt64($Reader.ReadBytes(8)[7..0], 0)
                        }

                        $AddressLength = [System.BitConverter]::ToUInt16($Reader.ReadBytes(2)[1..0], 0)
                        $AddressBytes = $Reader.ReadBytes($AddressLength)

                        if (($ProtocolType -eq 0x01 -and $Protocol -eq $IPv4) -or ($ProtocolType -eq 0x02 -and $Protocol -eq $IPv6)) {
                            $IPAddress = [System.Net.IPAddress]::new($AddressBytes).IPAddressToString
                            $Addresses.Add($IPAddress)
                        }
                        else {
                            $ProtocolBytes = [System.BitConverter]::GetBytes($Protocol)[7..0]
                            $ProtocolHex = [System.BitConverter]::ToString($ProtocolBytes)
                            $AddressHex = [System.BitConverter]::ToString($AddressBytes)

                            Write-Verbose "TlvType        : $TlvType"
                            Write-Verbose "TlvLength      : $TlvLength"
                            Write-Verbose "ProtocolType   : $ProtocolType"
                            Write-Verbose "ProtocolLength : $ProtocolLength"
                            Write-Verbose "ProtocolHex    : $ProtocolHex"
                            Write-Verbose "AddressLength  : $AddressLength"
                            Write-Verbose "AddressHex     : $AddressHex"
                            Write-Verbose "----------------------------------------------------------------"
                        }
                    }
                }
                else {
                    Write-Verbose "TlvType        : $TlvType"
                    Write-Verbose "TlvLength      : $TlvLength"
                    Write-Verbose "NumOfAddresses : $NumberOfAddresses"
                    Write-Verbose "----------------------------------------------------------------"
                }

                if ($Addresses.Count -gt 0) {
                    $Properties.Add($Tlv.Item([int]$TlvType), $Addresses)
                }
            }

            $TypeInt {
                $NativeVlan = [System.BitConverter]::ToUInt16($Reader.ReadBytes(2)[1..0], 0)
                $Properties.Add($Tlv.Item([int]$TlvType), $NativeVlan)
            }

            default {
                $Bytes = $Reader.ReadBytes($TlvLength - 4)
                $Chars = $Bytes -as [System.Char[]]
                $Hex = [System.BitConverter]::ToString($Bytes)
                $Ascii = $Chars -join ''

                Write-Verbose "TlvType        : $TlvType"
                Write-Verbose "TlvLength      : $TlvLength"
                Write-Verbose "Hex            : $Hex"
                Write-Verbose "Ascii          : $Ascii"
                Write-Verbose "----------------------------------------------------------------"
            }
        }
    }

    New-Object PSObject -Property $Properties
}
#endregion

#region function ConvertFrom-LLDPPacket
function ConvertFrom-LLDPPacket {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory = $true)]
        [byte[]]$Packet
    )

    begin {
        $TlvType = @{
            EndOfLLDPDU          = 0
            ChassisId            = 1
            PortId               = 2
            TimeToLive           = 3
            PortDescription      = 4
            SystemName           = 5
            SystemDescription    = 6
            ManagementAddress    = 8
            OrganizationSpecific = 127
        }
    }

    process {
        $Destination = [PhysicalAddress]::new($Packet[0..5])
        $Source = [PhysicalAddress]::new($Packet[6..11])
        $EtherType = [BitConverter]::ToString($Packet[12..13])

        Write-Verbose "Destination    : $Destination"
        Write-Verbose "Source         : $Source"
        Write-Verbose "EtherType      : $EtherType"
        Write-Verbose "----------------------------------------------------------------"

        $Offset = 14
        $Mask = 0x01FF
        $Hash = @{}

        while ($Offset -lt $Packet.Length) {
            $Type = $Packet[$Offset] -shr 1
            $Length = [BitConverter]::ToUInt16($Packet[($Offset + 1)..$Offset], 0) -band $Mask
            $Offset += 2

            switch ($Type) {
                $TlvType.ChassisId {
                    $Subtype = $Packet[($Offset)]

                    if ($SubType -in (1, 2, 3, 6, 7)) {
                        $Hash.Add('ChassisId', [System.Text.Encoding]::ASCII.GetString($Packet[($Offset + 1)..($Offset + $Length - 1)]))
                    }

                    if ($Subtype -eq 5) {
                        $AddressFamily = $Packet[($Offset + 1)]
                        if ($AddressFamily -in 1, 2) {
                            $Hash.Add('ChassisId', [IPAddress]::new($Packet[($Offset + 2)..($Offset + $Length - 1)]))
                        }
                        else {
                            $Bytes = $Packet[($Offset + 2)..($Offset + $Length - 1)]
                            $Hex = [System.BitConverter]::ToString($Bytes)
                            $Ascii = [System.Text.Encoding]::ASCII.GetString($Bytes)

                            Write-Verbose "TlvType        : $Type"
                            Write-Verbose "TlvLength      : $Length"
                            Write-Verbose "SubType        : $Subtype"
                            Write-Verbose "AddressFamily  : $AddressFamily"
                            Write-Verbose "Hex            : $Hex"
                            Write-Verbose "Ascii          : $Ascii"
                            Write-Verbose "----------------------------------------------------------------"
                        }
                    }

                    if ($Subtype -eq 4) {
                        $Hash.Add('ChassisId', [PhysicalAddress]::new($Packet[($Offset + 1)..($Offset + $Length - 1)]))
                    }

                    $Offset += $Length
                    break
                }

                $TlvType.PortId {
                    $Subtype = $Packet[($Offset)]

                    if ($SubType -in (1, 2, 5, 6, 7)) {
                        $Hash.Add('Port', [System.Text.Encoding]::ASCII.GetString($Packet[($Offset + 1)..($Offset + $Length - 1)]))
                    }

                    if ($Subtype -eq 4) {
                        $AddressFamily = $Packet[($Offset + 1)]
                        if ($AddressFamily -in 1, 2) {
                            $Hash.Add('Port', [IPAddress]::new($Packet[($Offset + 2)..($Offset + $Length - 1)]))
                        }
                        else {
                            $Bytes = $Packet[($Offset + 2)..($Offset + $Length - 1)]
                            $Hex = [System.BitConverter]::ToString($Bytes)
                            $Ascii = [System.Text.Encoding]::ASCII.GetString($Bytes)

                            Write-Verbose "TlvType        : $Type"
                            Write-Verbose "TlvLength      : $Length"
                            Write-Verbose "SubType        : $Subtype"
                            Write-Verbose "AddressFamily  : $AddressFamily"
                            Write-Verbose "Hex            : $Hex"
                            Write-Verbose "Ascii          : $Ascii"
                            Write-Verbose "----------------------------------------------------------------"
                        }
                    }

                    if ($Subtype -eq 3) {
                        $Hash.Add('Port', [PhysicalAddress]::new($Packet[($Offset + 1)..($Offset + $Length - 1)]))
                    }

                    $Offset += $Length
                    break
                }

                $TlvType.TimeToLive {
                    $Hash.Add('TimeToLive', [BitConverter]::ToUInt16($Packet[($Offset + 1)..$Offset], 0))
                    $Offset += $Length
                    break
                }

                $TlvType.PortDescription {
                    $Hash.Add('PortDescription', [System.Text.Encoding]::ASCII.GetString($Packet[$Offset..($Offset + $Length - 1)]))
                    $Offset += $Length
                    break
                }

                $TlvType.SystemName {
                    $Hash.Add('Device', [System.Text.Encoding]::ASCII.GetString($Packet[$Offset..($Offset + $Length - 1)]))
                    $Offset += $Length
                    break
                }

                $TlvType.SystemDescription {
                    $Hash.Add('SystemDescription', [System.Text.Encoding]::ASCII.GetString($Packet[$Offset..($Offset + $Length - 1)]))
                    $Offset += $Length
                    break
                }

                $TlvType.ManagementAddress {
                    $AddrLen = $Packet[($Offset)]
                    $Subtype = $Packet[($Offset + 1)]

                    if (-not $Hash.ContainsKey('IPAddress') -and $Subtype -in 1, 2) {
                        $Addresses = New-Object System.Collections.Generic.List[String]
                        $Hash.Add('IPAddress', $Addresses)
                    }

                    if ($Subtype -in 1, 2) {
                        $Addresses.Add(([System.Net.IPAddress][byte[]]$Packet[($Offset + 2)..($Offset + $AddrLen)]).IPAddressToString)
                    }
                    else {
                        $Bytes = $Packet[($Offset + 2)..($Offset + $AddrLen)]
                        $Hex = [System.BitConverter]::ToString($Bytes)
                        $Ascii = [System.Text.Encoding]::ASCII.GetString($Bytes)

                        Write-Verbose "TlvType        : $Type"
                        Write-Verbose "TlvLength      : $Length"
                        Write-Verbose "AddressLength  : $AddrLen"
                        Write-Verbose "SubType        : $Subtype"
                        Write-Verbose "Hex            : $Hex"
                        Write-Verbose "Ascii          : $Ascii"
                        Write-Verbose "----------------------------------------------------------------"
                    }

                    $Offset += $Length
                    break
                }

                $TlvType.OrganizationSpecific {
                    $OUI = [System.BitConverter]::ToString($Packet[($Offset)..($Offset + 2)])
                    $Subtype = $Packet[($Offset + 3)]

                    if ($OUI -eq '00-12-BB' -and $Subtype -eq 10) {
                        $Hash.Add('Model', [System.Text.Encoding]::ASCII.GetString($Packet[($Offset + 4)..($Offset + $Length - 1)]))
                    }

                    if ($OUI -eq '00-80-C2' -and $Subtype -eq 1) {
                        $Hash.Add('VLAN', [BitConverter]::ToUInt16($Packet[($Offset + 5)..($Offset + 4)], 0))
                    }

                    if ($OUI -eq '00-80-C2' -and $Subtype -eq 9) {
                        $ETSMask = [uint16]0x000F
                        $Pri0To3 = [BitConverter]::ToUInt16($Packet[($Offset + 6)..($Offset + 5)], 0)
                        $Pri4To7 = [BitConverter]::ToUInt16($Packet[($Offset + 8)..($Offset + 7)], 0)

                        $ETS = [PSCustomObject]@{
                            Willing = ($Packet[($Offset + 4)] -band (1 -shl 7)) -ne 0
                            PriorityAssignmentTable = @(
                                [PSCustomObject]@{ Priority = 0; TrafficClass = ($Pri0To3 -shr 12) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 1; TrafficClass = ($Pri0To3 -shr 8) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 2; TrafficClass = ($Pri0To3 -shr 4) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 3; TrafficClass = $Pri0To3 -band $ETSMask }
                                [PSCustomObject]@{ Priority = 4; TrafficClass = ($Pri4To7 -shr 12) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 5; TrafficClass = ($Pri4To7 -shr 8) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 6; TrafficClass = ($Pri4To7 -shr 4) -band $ETSMask }
                                [PSCustomObject]@{ Priority = 7; TrafficClass = $Pri4To7 -band $ETSMask }
                            )
                            BandwidthAssignmentTable = @(
                                [PSCustomObject]@{ Priority = 0; Bandwidth = $Packet[($Offset + 9)] }
                                [PSCustomObject]@{ Priority = 1; Bandwidth = $Packet[($Offset + 10)] }
                                [PSCustomObject]@{ Priority = 2; Bandwidth = $Packet[($Offset + 11)] }
                                [PSCustomObject]@{ Priority = 3; Bandwidth = $Packet[($Offset + 12)] }
                                [PSCustomObject]@{ Priority = 4; Bandwidth = $Packet[($Offset + 13)] }
                                [PSCustomObject]@{ Priority = 5; Bandwidth = $Packet[($Offset + 14)] }
                                [PSCustomObject]@{ Priority = 6; Bandwidth = $Packet[($Offset + 15)] }
                                [PSCustomObject]@{ Priority = 7; Bandwidth = $Packet[($Offset + 16)] }
                            )
                        }

                        if (-not ($Hash.ContainsKey('DCBX'))) {
                            $Hash.Add('DCBX', [PSCustomObject]@{IEEE = [PSCustomObject]@{}})
                        }

                        $Hash.DCBX.IEEE | Add-Member -NotePropertyName ETS -NotePropertyValue $ETS
                    }

                    if ($OUI -eq '00-80-C2' -and $Subtype -eq 11) {
                        $PFC = [PSCustomObject]@{
                            Willing = ($Packet[($Offset + 4)] -band (1 -shl 7)) -ne 0
                            FlowControl = 0..7 | ForEach-Object {
                                [PSCustomObject]@{
                                    Priority = $_
                                    Enabled = ($Packet[($Offset + 5)] -band (1 -shl $_)) -ne 0
                                }
                            }
                        }

                        if (-not ($Hash.ContainsKey('DCBX'))) {
                            $Hash.Add('DCBX', [PSCustomObject]@{IEEE = [PSCustomObject]@{}})
                        }

                        $Hash.DCBX.IEEE | Add-Member -NotePropertyName PFC -NotePropertyValue $PFC
                    }

                    if ($OUI -eq '00-1B-21' -and $Subtype -eq 2) {
                        if (-not ($Hash.ContainsKey('DCBX'))) {
                            $Hash.Add('DCBX', [PSCustomObject]@{CEE = [PSCustomObject]@{}})
                        }

                        $DCBXTLVBuffer = $Packet[($Offset + 4)..($Offset + $Length - 1)]
                        $DCBXTLVOffset = 0

                        while ($DCBXTLVOffset -lt $DCBXTLVBuffer.Length) {
                            $DCBXTLVType = $DCBXTLVBuffer[($DCBXTLVOffset)] -shr 1
                            $DCBXTLVLength = [BitConverter]::ToUInt16($DCBXTLVBuffer[($DCBXTLVOffset + 1)..$DCBXTLVOffset], 0) -band $Mask
                            $DCBXTLVOffset += 2

                            Write-Verbose "DCBXTLVType    : $DCBXTLVType"
                            Write-Verbose "DCBXTLVLength  : $DCBXTLVLength"

                            if ($DCBXTLVType -eq 2) {
                                $ETSMask = [uint16]0x000F
                                $Pri0To3 = [BitConverter]::ToUInt16($DCBXTLVBuffer[($DCBXTLVOffset + 5)..($DCBXTLVOffset + 4)], 0)
                                $Pri4To7 = [BitConverter]::ToUInt16($DCBXTLVBuffer[($DCBXTLVOffset + 7)..($DCBXTLVOffset + 6)], 0)

                                $ETS = [PSCustomObject]@{
                                    Enabled = ($DCBXTLVBuffer[($DCBXTLVOffset + 2)] -band (1 -shl 7)) -ne 0
                                    Willing = ($DCBXTLVBuffer[($DCBXTLVOffset + 2)] -band (1 -shl 6)) -ne 0
                                    PriorityAssignmentTable = @(
                                        [PSCustomObject]@{ Priority = 0; TrafficClass = ($Pri0To3 -shr 12) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 1; TrafficClass = ($Pri0To3 -shr 8) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 2; TrafficClass = ($Pri0To3 -shr 4) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 3; TrafficClass = $Pri0To3 -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 4; TrafficClass = ($Pri4To7 -shr 12) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 5; TrafficClass = ($Pri4To7 -shr 8) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 6; TrafficClass = ($Pri4To7 -shr 4) -band $ETSMask }
                                        [PSCustomObject]@{ Priority = 7; TrafficClass = $Pri4To7 -band $ETSMask }
                                    )
                                    BandwidthAssignmentTable = @(
                                        [PSCustomObject]@{ Priority = 0; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 8)] }
                                        [PSCustomObject]@{ Priority = 1; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 9)] }
                                        [PSCustomObject]@{ Priority = 2; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 10)] }
                                        [PSCustomObject]@{ Priority = 3; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 11)] }
                                        [PSCustomObject]@{ Priority = 4; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 12)] }
                                        [PSCustomObject]@{ Priority = 5; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 13)] }
                                        [PSCustomObject]@{ Priority = 6; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 14)] }
                                        [PSCustomObject]@{ Priority = 7; Bandwidth = $DCBXTLVBuffer[($DCBXTLVOffset + 15)] }
                                    )
                                }

                                $Hash.DCBX.CEE | Add-Member -NotePropertyName ETS -NotePropertyValue $ETS
                            }

                            if ($DCBXTLVType -eq 3) {
                                $PFC = [PSCustomObject]@{
                                    Enabled = ($DCBXTLVBuffer[($DCBXTLVOffset + 2)] -band (1 -shl 7)) -ne 0
                                    Willing = ($DCBXTLVBuffer[($DCBXTLVOffset + 2)] -band (1 -shl 6)) -ne 0
                                    FlowControl = 0..7 | ForEach-Object {
                                        [PSCustomObject]@{
                                            Priority = $_
                                            Enabled = ($DCBXTLVBuffer[($DCBXTLVOffset + 4)] -band (1 -shl $_)) -ne 0
                                        }
                                    }
                                }

                                $Hash.DCBX.CEE | Add-Member -NotePropertyName PFC -NotePropertyValue $PFC
                            }

                            $DCBXTLVOffset += $DCBXTLVLength
                        }
                    }

                    $Bytes = $Packet[($Offset + 4)..($Offset + $Length - 1)]
                    $Hex = [System.BitConverter]::ToString($Bytes)
                    $Ascii = [System.Text.Encoding]::ASCII.GetString($Bytes)

                    Write-Verbose "TlvType        : $Type"
                    Write-Verbose "TlvLength      : $Length"
                    Write-Verbose "OUI            : $OUI"
                    Write-Verbose "SubType        : $SubType"
                    Write-Verbose "Hex            : $Hex"
                    Write-Verbose "Ascii          : $Ascii"
                    Write-Verbose "----------------------------------------------------------------"

                    $Offset += $Length
                    break
                }

                $TlvType.EndOfLLDPDU {
                    Write-Verbose "TlvName        : End Of LLDPDU"
                    Write-Verbose "TlvType        : $Type"
                    Write-Verbose "TlvLength      : $Length"
                    Write-Verbose "----------------------------------------------------------------"
                }

                default {
                    $Bytes = $Packet[$Offset..($Offset + $Length - 1)]
                    $Hex = [System.BitConverter]::ToString($Bytes)
                    $Ascii = [System.Text.Encoding]::ASCII.GetString($Bytes)

                    Write-Verbose "TlvType        : $Type"
                    Write-Verbose "TlvLength      : $Length"
                    Write-Verbose "Hex            : $Hex"
                    Write-Verbose "Ascii          : $Ascii"
                    Write-Verbose "----------------------------------------------------------------"

                    $Offset += $Length
                    break
                }
            }
        }
        [PSCustomObject]$Hash
    }

    end {}
}
#endregion

#region function Export-Pcap
function Export-Pcap {
    [CmdletBinding(DefaultParameterSetName = 'DiscoveryProtocolPacket')]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true, ParameterSetName = 'DiscoveryProtocolPacket')]
        [DiscoveryProtocolPacket[]]$Packet,

        [Parameter(Mandatory = $true, ParameterSetName = 'BytesAndDateTime')]
        [byte[]]$Bytes,

        [Parameter(Mandatory = $false, ParameterSetName = 'BytesAndDateTime')]
        [datetime]$DateTime = (Get-Date),

        [Parameter(Mandatory = $true)]
        [ValidateScript( {
                if ([System.IO.Path]::IsPathRooted($_)) {
                    $AbsolutePath = $_
                }
                else {
                    $AbsolutePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($_)
                }
                if (-not(Test-Path (Split-Path $AbsolutePath -Parent))) {
                    throw "Folder does not exist"
                }
                if ($_ -notmatch '\.pcap$') {
                    throw "Extension must be pcap"
                }
                return $true
            })]
        [System.IO.FileInfo]$Path,

        [Parameter(Mandatory = $false)]
        [switch]$Invoke
    )

    begin {
        [uint32]$magicNumber = '0xa1b2c3d4'
        [uint16]$versionMajor = 2
        [uint16]$versionMinor = 4
        [int32] $thisZone = 0
        [uint32]$sigFigs = 0
        [uint32]$snapLen = 65536
        [uint32]$network = 1

        $stream = New-Object System.IO.MemoryStream
        $writer = New-Object System.IO.BinaryWriter $stream

        $writer.Write($magicNumber)
        $writer.Write($versionMajor)
        $writer.Write($versionMinor)
        $writer.Write($thisZone)
        $writer.Write($sigFigs)
        $writer.Write($snapLen)
        $writer.Write($network)
    }

    process {
        switch ($PSCmdlet.ParameterSetName) {
            'DiscoveryProtocolPacket' {
                foreach ($item in $Packet) {
                    [uint32]$tsSec = ([DateTimeOffset]$item.TimeCreated).ToUnixTimeSeconds()
                    [uint32]$tsUsec = $item.TimeCreated.Millisecond
                    [uint32]$inclLen = $item.FragmentSize
                    [uint32]$origLen = $inclLen

                    $writer.Write($tsSec)
                    $writer.Write($tsUsec)
                    $writer.Write($inclLen)
                    $writer.Write($origLen)
                    $writer.Write($item.Fragment)
                }
            }
            'BytesAndDateTime' {
                [uint32]$tsSec = ([DateTimeOffset]$DateTime).ToUnixTimeSeconds()
                [uint32]$tsUsec = $DateTime.Millisecond
                [uint32]$inclLen = $Bytes.Length
                [uint32]$origLen = $inclLen

                $writer.Write($tsSec)
                $writer.Write($tsUsec)
                $writer.Write($inclLen)
                $writer.Write($origLen)
                $writer.Write($Bytes)
            }
        }
    }

    end {
        $bytes = $stream.ToArray()

        $stream.Dispose()
        $writer.Dispose()

        if (-not([System.IO.Path]::IsPathRooted($Path))) {
            $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        }

        [System.IO.File]::WriteAllBytes($Path, $bytes)

        if ($Invoke) {
            Invoke-Item -Path $Path
        }
    }
}
#endregion

# =====================================================================
# 3. YOL VE DOSYA HAZIRLIKLARI (EXE VE PS1 UYUMLU)
# =====================================================================
$BaseDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BaseDir)) { $BaseDir = [AppDomain]::CurrentDomain.BaseDirectory }
if ([string]::IsNullOrWhiteSpace($BaseDir)) { $BaseDir = (Get-Location).Path }

$ReportDir = Join-Path -Path $BaseDir -ChildPath "reports"
if (-not (Test-Path -Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
$ReportPath = Join-Path -Path $ReportDir -ChildPath "LokiPing_Scan_Results.csv"

# Arka Plan Master Hafıza Listesi
$MasterList = New-Object System.Collections.Generic.List[PSObject]

# Global bayrak: İptal butonu için
$script:CancelScan = $false

# MAC OUI Üretici Tablosu
$OuiTable = @{
    # --- SUNUCU, SANALLAŞTIRMA VE PC ---
    "00:05:5D"="D-Link"; "00:0C:29"="VMware"; "00:50:56"="VMware"; "00:05:69"="VMware"
    "00:15:5D"="Hyper-V"; "00:1A:A0"="Dell"; "00:14:22"="Dell"; "00:18:F8"="Dell"; "00:1D:09"="Dell"; "00:21:70"="Dell"; "00:22:19"="Dell"
    "00:24:E8"="Dell"; "00:26:B9"="Dell"; "14:FE:B5"="Dell"; "28:6B:35"="Dell"; "34:17:EB"="Dell"; "44:A8:42"="Dell"; "5C:F9:DD"="Dell"
    "74:86:7A"="Dell"; "84:2B:2B"="Dell"; "88:6D:6D"="Dell"; "90:B1:1C"="Dell"; "B8:CA:3A"="Dell"; "BC:30:5B"="Dell"; "D4:AE:52"="Dell"
    "E0:07:1B"="Dell"; "F8:B1:56"="Dell"; "00:02:55"="Dell PowerConnect"; "00:06:5B"="Dell PowerConnect"
    "F4:CE:46"="HP"; "00:08:02"="HP"; "3C:D9:2B"="HP"; "C0:25:A5"="HP"; "9C:8E:99"="HP"
    "00:1B:21"="Intel"; "00:1E:67"="Intel"; "3C:97:0E"="Lenovo"; "48:2A:E3"="Lenovo"; "8C:16:45"="Lenovo"
    "00:1E:06"="ASustek"; "00:1F:C6"="ASustek"; "00:1D:60"="ASustek"; "00:26:18"="ASUS"
    
    # --- NETWORK (SWITCH, ROUTER, FIREWALL, AP) ---
    "00:00:0C"="Cisco"; "00:01:42"="Cisco"; "00:17:C5"="Cisco"
    "24:5A:4C"="Ubiquiti"; "74:83:C2"="Ubiquiti"; "00:1C:42"="Parallels"; "08:00:27"="VirtualBox"
    "E0:D5:5E"="TP-Link"; "50:C7:BF"="TP-Link"; "00:0E:2E"="Edimax"; "00:0B:6B"="Wistron"
    "00:1A:E8"="Fortinet"; "00:09:0F"="FortiGate"; "70:4C:A5"="Fortinet"; "08:5B:0E"="Fortinet"; "04:D5:90"="Fortinet"
    "00:0C:42"="MikroTik"; "B8:69:F4"="MikroTik"
    
    # --- PDU VE GÜÇ YÖNETİMİ ---
    "00:19:85"="Vertiv PDU"; "00:0E:5E"="APC PDU"; "00:C0:B7"="APC PDU"; "00:20:85"="Eaton PDU"; "00:0D:DC"="Raritan PDU"; "00:0A:D9"="CyberPower"
    
    # --- YAZICI (PRINTER) MARKALARI ---
    "00:10:83"="HP Printer"; "00:80:77"="Brother"; "3C:2A:F4"="Brother"; "00:00:48"="Epson"; "00:26:AB"="Epson"
    "00:00:85"="Canon"; "00:1E:8F"="Canon"; "00:00:AA"="Xerox"; "00:20:00"="Lexmark"; "00:00:74"="Ricoh"; "00:C0:EE"="Kyocera"
    
    # --- TELEFON (VOIP) VE MOBİL (APPLE/SAMSUNG) ---
    "00:04:F2"="Polycom"; "00:15:65"="Yealink"; "00:0B:82"="Grandstream"; "00:04:0D"="Avaya"
    "00:1C:B3"="Apple"; "00:1E:52"="Apple"; "00:23:12"="Apple"; "00:25:00"="Apple"; "00:26:08"="Apple"; "00:16:CB"="Apple"
    "00:0C:E7"="Samsung"; "00:1A:11"="Google"
    
    # --- DİĞER (NAS, IoT vs.) ---
    "00:17:88"="Philips"; "00:11:32"="Synology"; "00:08:9B"="QNAP"; "00:E0:4C"="Realtek"
}

# =====================================================================
# 4. ÇOKLU DİL KÜTÜPHANESİ (I18N DICTIONARY)
# =====================================================================
$Lang = @{
    'EN' = @{
        MenuFile         = "_File"
        MenuSaveList     = "Save IP Range List..."
        MenuLoadList     = "Load IP Range List..."
        MenuHelp         = "_Help"
        MenuHowToUse     = "How to Use..."
        LblTarget        = "Target IP / Ranges:"
        BtnMyNetwork     = "My Network"
        BtnStart         = "Start Scan"
        ChkOffline       = "Show Offline Devices"
        BtnProtocols     = "Ports / Protocols ▼"
        ChkProtLLDP      = "LLDP (Switch Info)"
        ChkProtTraceRoute= "Traceroute (Hop Count)"
        LblCustomPort    = "Custom Port:"
        LLDPUnselected   = "LLDP Not Selected"
        BtnExportCSV     = "Export CSV"
        Finished         = "Finished"
        LblSearch        = "Search / Filter:"
        DashTotal        = "Total Scanned"
        DashOnline       = "Online Devices"
        DashWinRM        = "WinRM Active (PC)"
        DashLLDP         = "Switch Found"
        DashFirewall     = "Firewall Found"
        DashPDU          = "PDU Found"
        StatusReady      = "Ready. Enter IP or range and click 'Start Scan'."
        StatusScanning   = "Scanning network: {0}% ({1} / {2} IP) - Currently scanning: {3}"
        StatusDone       = "Scan completed! 100% - Total {0} records listed."
        ErrNoInput       = "Please enter a valid IP or IP range!"
        ErrNoValidFormat = "No valid IP format found!"
        WarnTitle        = "Warning"
        ErrTitle         = "Error"
        ColStatus        = "Status"
        ColTime          = "Timestamp"
        ColClientIP      = "Client IP"
        ColPing          = "Ping"
        ColWinRM         = "WinRM"
        ColCompName      = "Computer Name"
        ColUser          = "User"
        ColOS            = "Operating System"
        ColCPU           = "CPU"
        ColRAM           = "RAM"
        ColGPU           = "Graphics Card (GPU)"
        ColDisk          = "Disk Info"
        ColMAC           = "PC MAC (Physical)"
        ColOpenPorts     = "Open Ports / Services"
        ColManufacturer  = "Manufacturer & Model"
        ColSwitch        = "Switch Name"
        ColPort          = "Port"
        ColVLAN          = "VLAN"
        ColUptime        = "Uptime"
		DashPrinter      = "Printers / Phones"
        DashWeb          = "Web Interfaces (80/443)"
        PingOpen         = "Open"
        PingClosed       = "Closed"
        WinRMOpen        = "Open"
        WinRMClosed      = "Closed"
        Querying         = "Querying..."
        NoWiredCard      = "No Active Card"
        Unreachable      = "Unreachable"
        NoLLDP           = "No LLDP Data"
        NoLLDPWifi       = "Wi-Fi (No LLDP)"
        LLDPErr          = "LLDP Error"
        SessionClosed    = "Session Closed"
        NetworkDevice    = "Network Device (Switch/Router)"
        PrinterOther     = "Printer/Phone/Other"
        OfflineNode      = "Offline / No Response"
        CmRdp            = "RDP Connect"
        CmCopyIp         = "Copy IP Address"
        CmCopyName       = "Copy Computer Name"
        CmCopyMac        = "Copy MAC Address"
        CmSystemDetails  = "System & Hardware Details..."
        CmOpenC          = "Open C$ Share"
        CmOpenWeb        = "Open Web Interface"
        CmLivePing       = "Continuous Ping (-t)"
        CmWoL            = "Wake-on-LAN (WoL)"
        HelpTitle        = "LokiPing - User Manual"
		UnknownDevice    = "Could Not Detect"
        HelpText         = "1. IP Input Rules:`n   • My Network: Click 'My Network' to automatically detect your connected IP subnet.`n   • Custom Range Scan: Write 192.168.50.100-150 (Scans 100 to 150 inclusive)`n`n2. Hardware & System Inspection:`n   • Right-click any row and select 'System & Hardware Details...' to view CPU, RAM, GPU, Disks, Device ID, Product ID, OS Build, and Install Date.`n`n3. Advanced Features:`n   • Executive Dashboard: 6 summary cards show real-time stats for Online, WinRM, Switches, Firewalls, and PDUs.`n   • Smart Device Naming: Non-WinRM network hardware (PDUs, Switches, Firewalls) automatically show their detected Manufacturer in the Computer Name field.`n   • Quick Actions: Right click to Ping, Wake-on-LAN, Copy MAC, or open C$ Admin Share.`n   • Direct CIM/WMI Engine: Queries remote system hardware specs instantly without WinRM execution delays.`n   • ARP Layer-2 Resolution: Resolves MAC address via SendARP API even if WinRM is disabled.`n`n4. Search & Exports:`n   • Real-time Search Box: Filter results instantly by typing IP, Hostname, CPU, Manufacturer or User.`n   • Click 'Export CSV' to save full scan results to any directory."
    }
    'TR' = @{
        MenuFile         = "_Dosya"
        MenuSaveList     = "IP Blok Listesini Kaydet..."
        MenuLoadList     = "IP Blok Listesini Yükle..."
        MenuHelp         = "_Yardım"
        MenuHowToUse     = "Kullanım Kılavuzu..."
        LblTarget        = "Hedef IP / Bloklar:"
        BtnMyNetwork     = "Ağım"
        BtnStart         = "Taramayı Başlat"
        ChkOffline       = "Kapalı Cihazları Göster"
        BtnProtocols     = "Portlar / Protokoller ▼"
        ChkProtLLDP      = "LLDP (Switch Bilgisi)"
        ChkProtTraceRoute= "Traceroute (Ağ İzleme)"
        LblCustomPort    = "Özel Port:"
        LLDPUnselected   = "LLDP Seçilmedi"
        BtnExportCSV     = "CSV Dışa Aktar"
        Finished         = "Tamamlandı"
        LblSearch        = "Arama / Filtre:"
        DashTotal        = "Taranan Cihaz"
        DashOnline       = "Aktif (Online)"
        DashWinRM        = "WinRM Açık (PC)"
        DashLLDP         = "Switch Bulundu"
        DashFirewall     = "Firewall Bulundu"
        DashPDU          = "PDU Bulundu"
        StatusReady      = "Hazır. IP veya blok yazıp 'Taramayı Başlat' butonuna basın."
        StatusScanning   = "Ağ taranıyor: %{0} ({1} / {2} IP) - Şu an taranan: {3}"
        StatusDone       = "Tarama tamamlandı! %100 - Toplam {0} kayıt listelendi."
        ErrNoInput       = "Lütfen geçerli bir IP veya IP bloğu girin!"
        ErrNoValidFormat = "Geçerli bir IP formatı bulunamadı!"
        WarnTitle        = "Uyarı"
        ErrTitle         = "Hata"
        ColStatus        = "Durum"
        ColTime          = "Zaman"
        ColClientIP      = "Client IP"
        ColPing          = "Ping"
        ColWinRM         = "WinRM"
        ColCompName      = "Bilgisayar Adı"
        ColUser          = "Kullanıcı"
        ColOS            = "İşletim Sistemi"
        ColCPU           = "İşlemci"
        ColRAM           = "RAM"
        ColGPU           = "Ekran Kartı (GPU)"
        ColDisk          = "Disk Bilgisi"
        ColMAC           = "PC MAC (Fiziksel)"
        ColOpenPorts     = "Açık Portlar / Servisler"
        ColManufacturer  = "Marka & Model"
        ColSwitch        = "Switch Adı"
        ColPort          = "Port"
        ColVLAN          = "VLAN"
        ColUptime        = "Çalışma Süresi"
		DashPrinter      = "Yazıcılar / Telefonlar"
        DashWeb          = "Web Arayüzleri (80/443)"
        PingOpen         = "Acik"
        PingClosed       = "Kapali"
        WinRMOpen        = "Acik"
        WinRMClosed      = "Kapali"
        Querying         = "Sorgulanıyor..."
        NoWiredCard      = "Aktif Kart Yok"
        Unreachable      = "Erisilemedi"
        NoLLDP           = "LLDP Bilgisi Yok"
        NoLLDPWifi       = "Wi-Fi (LLDP Desteklenmez)"
        LLDPErr          = "LLDP Hata"
        SessionClosed    = "Oturum Kapali"
        NetworkDevice    = "Ağ Cihazı (Switch/Router)"
        PrinterOther     = "Yazici/Telefon/Diger"
        OfflineNode      = "Kapalı / Yanıt Yok"
        CmRdp            = "RDP Bağlan"
        CmCopyIp         = "IP Adresini Kopyala"
        CmCopyName       = "Bilgisayar Adını Kopyala"
        CmCopyMac        = "MAC Adresini Kopyala"
        CmSystemDetails  = "Sistem & Donanım Detayları..."
        CmOpenC          = "C$ Paylaşımını Aç"
        CmOpenWeb        = "Web Arayüzünü Aç"
        CmLivePing       = "Sürekli Ping (-t)"
        CmWoL            = "Wake-on-LAN (Cihazı Aç)"
        HelpTitle        = "LokiPing - Kullanım Kılavuzu"
		UnknownDevice    = "Tespit Edilemedi"
        HelpText         = "1. IP Arama Kuralları:`n   • Ağım Butonu: 'Ağım' butonuna basarak o an bağlı olduğunuz IP bloğunu otomatik tespit edebilirsiniz.`n   • IP Aralığı Taraması: 192.168.50.100-150 yazarak doğrudan 100 ile 150 arasını kapsayabilirsiniz.`n`n2. Donanım & Sistem Detayları:`n   • Tablodaki herhangi bir satıra sağ tıklayıp 'Sistem & Donanım Detayları...' seçeneğine basarak detayları görebilirsiniz.`n`n3. Akıllı Cihaz İsimlendirme & Kararlı LLDP Motoru:`n   • Kararlı LLDP motoru ile bağlı cihazların bağlı olduğu Switch, Port ve VLAN bilgisi yakalanır.`n   • Wi-Fi kullanan cihazlarda LLDP paketi yakalanamayacağı için 30 saniye boşa beklenmez, anında atlanır.`n   • PDU, Switch, Firewall gibi ağ donanımlarında bilgisayar adı yerine doğrudan tespit edilen üretici ismi yansıtılır.`n   • Özet İstatistik Paneli: 6 adet canlı bilgi kartı.`n`n4. Canlı Arama ve Dışa Aktar:`n   • Arama Kutusu: Sonuçları anında filtreleyebilirsiniz.`n   • 'CSV Dışa Aktar' butonu ile sonuçları rapor olarak kaydedebilirsiniz."
    }
}

function Get-CurrentLang {
    if ($MenuLangTR -and $MenuLangTR.IsChecked) { return $Lang['TR'] }
    return $Lang['EN']
}

function Get-FastHostName {
    param([string]$IP)
    try {
        $asyncResult = [System.Net.Dns]::BeginGetHostEntry($IP, $null, $null)
        if ($asyncResult.AsyncWaitHandle.WaitOne(1000)) {
            return ([System.Net.Dns]::EndGetHostEntry($asyncResult)).HostName
        }
    } catch {}
    return "DNS Record Missing"
}

function Get-CIDRRange {
    param([string]$CIDR)
    if ($CIDR -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
        $ipStr = $Matches[1]
        $bits = [int]$Matches[2]
        if ($bits -lt 0 -or $bits -gt 32) { return $null }
        
        try {
            $ip = [System.Net.IPAddress]::Parse($ipStr)
            $ipBytes = $ip.GetAddressBytes()
            [Array]::Reverse($ipBytes)
            [uint32]$ipInt = [System.BitConverter]::ToUInt32($ipBytes, 0)
            
            [uint32]$maskInt = if ($bits -eq 0) { 0 } else { [uint32]::MaxValue -shl (32 - $bits) }
            [uint32]$networkInt = $ipInt -band $maskInt
            [uint32]$broadcastInt = $networkInt -bor ([uint32]::MaxValue -bxor $maskInt)
            
            $startBytes = [System.BitConverter]::GetBytes($networkInt)
            [Array]::Reverse($startBytes)
            $startIp = ([System.Net.IPAddress]$startBytes).ToString()
            
            $endBytes = [System.BitConverter]::GetBytes($broadcastInt)
            [Array]::Reverse($endBytes)
            $endIp = ([System.Net.IPAddress]$endBytes).ToString()
            
            $count = $broadcastInt - $networkInt + 1
            
            return [PSCustomObject]@{
                StartIP = $startIp
                EndIP = $endIp
                Count = $count
                StartInt = $networkInt
                EndInt = $broadcastInt
            }
        } catch {}
    }
    return $null
}

function Test-FastPort {
    param([string]$IP, [int]$Port, [int]$TimeoutMs = 150)
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($IP, $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            if ($client.Connected) {
                $client.Close()
                return $true
            }
        }
        $client.Close()
    } catch {}
    return $false
}

function Get-FastNetBIOSGroup {
    param([string]$IP)
    try {
        $nbtOut = nbtstat -A $IP 2>$null
        if ($nbtOut) {
            $groupLine = $nbtOut | Where-Object { $_ -match '<00>\s+GROUP' -or $_ -match '<1E>\s+GROUP' } | Select-Object -First 1
            if ($groupLine -match '^\s*(\S+)') {
                return $Matches[1].Trim()
            }
        }
    } catch {}
    return $null
}

function Get-FastTraceRoute {
    param([string]$IP, [int]$MaxHops = 15, [int]$TimeoutMs = 150)
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        for ($ttl = 1; $ttl -le $MaxHops; $ttl++) {
            $options = New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)
            $buffer = [byte[]]::new(32)
            $reply = $ping.Send($IP, $TimeoutMs, $buffer, $options)
            if ($null -ne $reply) {
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    return "$ttl Hops"
                }
            }
        }
    } catch {}
    return $null
}

function Get-ManufacturerFromMAC {
    param([string]$Mac)
    if ([string]::IsNullOrWhiteSpace($Mac) -or $Mac -eq "-" -or $Mac -like "*Erisilemedi*" -or $Mac -like "*Unreachable*" -or $Mac -like "*Yok*") { return "-" }
    $cleanMac = $Mac.Replace("-", ":").Replace(".", ":").ToUpper()
    if ($cleanMac.Length -ge 8) {
        $oui = $cleanMac.Substring(0, 8)
        if ($OuiTable.ContainsKey($oui)) {
            return $OuiTable[$oui]
        }
    }
    return "-"
}

function Send-WoLPacket {
    param([string]$MacAddress)
    try {
        if ($MacAddress -match '^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$') {
            $mac = $MacAddress -replace '[:-]', ''
            $macBytes = [byte[]]::new(6)
            for ($i = 0; $i -lt 6; $i++) { $macBytes[$i] = [convert]::ToByte($mac.Substring($i*2, 2), 16) }
            $packet = [byte[]](,@(255)*6) + ($macBytes * 16)
            $udp = New-Object System.Net.Sockets.UdpClient
            $udp.Connect([System.Net.IPAddress]::Broadcast, 9)
            $udp.Send($packet, $packet.Length) | Out-Null
            $udp.Close()
            return $true
        }
    } catch {}
    return $false
}

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="LokiPing v6.2 Ultimate - IT Admin Network Scanner" Height="800" Width="1620" 
        WindowStartupLocation="CenterScreen" ShowInTaskbar="True">
    
    <!-- YENİ EKLENEN BUTON ANİMASYON STİLİ BURAYA GELECEK -->
    <Window.Resources>
        <Style TargetType="Button">
            <Setter Property="RenderTransformOrigin" Value="0.5,0.5"/>
            <Setter Property="RenderTransform">
                <Setter.Value>
                    <ScaleTransform ScaleX="1" ScaleY="1"/>
                </Setter.Value>
            </Setter>
            <Style.Triggers>
                <Trigger Property="IsPressed" Value="True">
                    <Trigger.EnterActions>
                        <BeginStoryboard>
                            <Storyboard>
                                <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="0.95" Duration="0:0:0.05"/>
                                <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="0.95" Duration="0:0:0.05"/>
                            </Storyboard>
                        </BeginStoryboard>
                    </Trigger.EnterActions>
                    <Trigger.ExitActions>
                        <BeginStoryboard>
                            <Storyboard>
                                <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="1.0" Duration="0:0:0.05"/>
                                <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="1.0" Duration="0:0:0.10"/>
                            </Storyboard>
                        </BeginStoryboard>
                    </Trigger.ExitActions>
                </Trigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>
    <!-- STİL BLOĞU SONU -->

    <Grid Margin="10">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- Satır 0: Üst Menü Barı -->
        <Menu Grid.Row="0" Margin="0,0,0,10" Background="#F5F5F5" Padding="3">
            <MenuItem Name="MenuFile" Header="_File" FontWeight="SemiBold">
                <MenuItem Name="MenuSaveList" Header="Save IP Range List..."/>
                <MenuItem Name="MenuLoadList" Header="Load IP Range List..."/>
            </MenuItem>
            <MenuItem Name="MenuHelp" Header="_Help" FontWeight="SemiBold">
            <MenuItem Name="MenuHowToUse" Header="How to Use..."/>
            </MenuItem>
            <MenuItem Name="MenuLang" Header="🌐 Language" FontWeight="SemiBold">
                <MenuItem Name="MenuLangEN" Header="English" IsCheckable="True" IsChecked="True"/>
                <MenuItem Name="MenuLangTR" Header="Türkçe" IsCheckable="True" IsChecked="False"/>
            </MenuItem>
        </Menu>

        <!-- Satır 1: Kontrol Paneli -->
        <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,0,0,10">
            <TextBlock Name="LblTarget" Text="Target IP / Ranges:" VerticalAlignment="Center" FontWeight="Bold" Margin="0,0,8,0"/>
            <TextBox Name="TxtHedef" Width="260" Height="28" VerticalContentAlignment="Center" Margin="0,0,8,0"/>
            
            <Button Name="BtnMyNetwork" Content="My Network" Width="90" Height="28" Background="#4A6572" Foreground="White" FontWeight="Bold" Margin="0,0,8,0"/>
            <Button Name="BtnBaslat" Content="Start Scan" Width="100" Height="28" Background="#007ACC" Foreground="White" FontWeight="Bold" Margin="0,0,5,0"/>
            <Button Name="BtnDur" Content="Stop Scan" Width="100" Height="28" Background="#D32F2F" Foreground="White" FontWeight="Bold" Margin="0,0,12,0" IsEnabled="False"/>
            
            <CheckBox Name="ChkKapali" Content="Show Offline Devices" VerticalAlignment="Center" FontWeight="SemiBold" IsChecked="False" Margin="0,0,12,0"/>
            
            <Grid Margin="0,0,12,0">
                <ToggleButton Name="BtnProtocols" Content="Ports / Protocols ▼" Width="145" Height="28" FontWeight="SemiBold"/>
                <Popup Name="PopProtocols" StaysOpen="False" PlacementTarget="{Binding ElementName=BtnProtocols}" Placement="Bottom">
                    <Border Background="White" BorderBrush="DarkGray" BorderThickness="1" Padding="10" CornerRadius="3">
                        <StackPanel Width="200">
                            <CheckBox Name="ChkProtLLDP" Content="LLDP (Switch Info)" Margin="0,3" FontWeight="SemiBold"/>
                            <CheckBox Name="ChkProtTraceRoute" Content="Traceroute (Hop Count)" Margin="0,3" FontWeight="SemiBold"/>
                            <Separator Margin="0,3"/>
                            <CheckBox Name="ChkProtHTTP" Content="HTTP (80)" Margin="0,2"/>
                            <CheckBox Name="ChkProtHTTPS" Content="HTTPS (443)" Margin="0,2"/>
                            <CheckBox Name="ChkProtSSH" Content="SSH (22)" Margin="0,2"/>
                            <CheckBox Name="ChkProtTelnet" Content="Telnet (23)" Margin="0,2"/>
							<CheckBox Name="ChkProtSIP" Content="SIP (5060)" Margin="0,2"/>
                            <CheckBox Name="ChkProtNetBIOS" Content="NetBIOS" Margin="0,2"/>
                            <CheckBox Name="ChkProtRDP" Content="RDP (3389)" Margin="0,2"/>
                            <Separator Margin="0,4"/>
                            <StackPanel Orientation="Horizontal" Margin="0,2">
                                <TextBlock Name="LblCustomPort" Text="Custom Port:" VerticalAlignment="Center" Margin="0,0,5,0"/>
                                <TextBox Name="TxtCustomPort" Width="60" Height="22" VerticalContentAlignment="Center"/>
                            </StackPanel>
                        </StackPanel>
                    </Border>
                </Popup>
            </Grid>
        </StackPanel>

		<!-- Satır 2: Durum Çubuğu (Üste Taşındı) -->
        <Grid Grid.Row="2" Margin="0,0,0,10">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
                <ColumnDefinition Width="240"/>
            </Grid.ColumnDefinitions>
            <TextBlock Name="TxtStatus" Grid.Column="0" Text="Ready." Foreground="Gray" FontWeight="SemiBold" VerticalAlignment="Center"/>
            <TextBlock Name="TxtFinished" Grid.Column="1" Text="Finished" Foreground="ForestGreen" FontWeight="Bold" VerticalAlignment="Center" Margin="0,0,10,0" Visibility="Collapsed"/>
            <ProgressBar Name="ProgBar" Grid.Column="2" Height="18" Minimum="0" Maximum="100" Value="0" Visibility="Collapsed" Foreground="#D35400"/>
        </Grid>

<!-- Satır 3: Dashboard (4 Sütun x 2 Satır = 8 Kart) -->
        <UniformGrid Grid.Row="3" Columns="4" Margin="0,0,0,10">
            <!-- 1. Toplam -->
            <Border Background="#E3F2FD" BorderBrush="#90CAF9" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashTotal" Text="Total Scanned" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashTotal" Text="0" FontSize="18" Foreground="#1565C0" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 2. Aktif -->
            <Border Background="#E8F5E9" BorderBrush="#A5D6A7" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashOnline" Text="Online Devices" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashOnline" Text="0" FontSize="18" Foreground="#2E7D32" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 3. WinRM (PC) -->
            <Border Background="#F3E5F5" BorderBrush="#CE93D8" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashWinRM" Text="WinRM Active (PC)" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashWinRM" Text="0" FontSize="18" Foreground="#6A1B9A" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 4. Switch -->
            <Border Background="#FFF3E0" BorderBrush="#FFCC80" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashLLDP" Text="Switch Found" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashLLDP" Text="0" FontSize="18" Foreground="#EF6C00" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 5. Firewall -->
            <Border Background="#FFEBEE" BorderBrush="#FFCDD2" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashFirewall" Text="Firewall Found" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashFirewall" Text="0" FontSize="18" Foreground="#C62828" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 6. PDU -->
            <Border Background="#E0F7FA" BorderBrush="#80DEEA" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashPDU" Text="PDU Found" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashPDU" Text="0" FontSize="18" Foreground="#00838F" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 7. YENİ: Printers & Phones -->
            <Border Background="#E8EAF6" BorderBrush="#9FA8DA" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashPrinter" Text="Printers / Phones" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashPrinter" Text="0" FontSize="18" Foreground="#283593" FontWeight="Bold"/>
                </StackPanel>
            </Border>
            <!-- 8. YENİ: Web Interfaces -->
            <Border Background="#FBE9E7" BorderBrush="#FFAB91" BorderThickness="1" CornerRadius="5" Margin="2" Padding="6,8">
                <StackPanel>
                    <TextBlock Name="LblDashWeb" Text="Web Interfaces (80/443)" FontSize="10" Foreground="#555" FontWeight="SemiBold"/>
                    <TextBlock Name="TxtDashWeb" Text="0" FontSize="18" Foreground="#D84315" FontWeight="Bold"/>
                </StackPanel>
            </Border>
        </UniformGrid>

        <!-- Satır 4: Arama ve Filtre Çubuğu (Tablonun Sol Üstü) -->
        <StackPanel Grid.Row="4" Orientation="Horizontal" Margin="0,0,0,5">
            <TextBlock Name="LblSearch" Text="Search:" VerticalAlignment="Center" FontWeight="SemiBold" Margin="0,0,5,0"/>
            <TextBox Name="TxtSearch" Width="200" Height="26" VerticalContentAlignment="Center" ToolTip="Filter results in real-time"/>
        </StackPanel>

        <!-- Satır 5: Tablo -->
        <DataGrid Name="GridResults" Grid.Row="5" AutoGenerateColumns="False" IsReadOnly="True" 
                  GridLinesVisibility="Horizontal" HeadersVisibility="Column"
                  HorizontalScrollBarVisibility="Auto" VerticalScrollBarVisibility="Auto">
            
            <DataGrid.ContextMenu>
                <ContextMenu Name="GridCtxMenu">
                    <MenuItem Name="CmSystemDetails" Header="System Details..." FontWeight="Bold"/>
                    <Separator/>
                    <MenuItem Name="CmRdp" Header="RDP Connect"/>
                    <MenuItem Name="CmOpenC" Header="Open C$ Share"/>
                    <MenuItem Name="CmOpenWeb" Header="Open Web Interface"/>
                    <MenuItem Name="CmLivePing" Header="Continuous Ping (-t)"/>
                    <MenuItem Name="CmWoL" Header="Wake-on-LAN (WoL)"/>
                    <Separator/>
                    <MenuItem Name="CmCopyIp" Header="Copy IP Address"/>
                    <MenuItem Name="CmCopyName" Header="Copy Computer Name"/>
                    <MenuItem Name="CmCopyMac" Header="Copy MAC Address"/>
                </ContextMenu>
            </DataGrid.ContextMenu>

			<DataGrid.Columns>
                <DataGridTemplateColumn Header="Status" Width="60" CanUserSort="True" SortMemberPath="IsOnline">
                    <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                            <Ellipse Width="12" Height="12" Margin="5,0" HorizontalAlignment="Center">
                                <Ellipse.Style>
                                    <Style TargetType="Ellipse">
                                        <Setter Property="Fill" Value="#E74C3C"/>
                                        <Style.Triggers>
                                            <DataTrigger Binding="{Binding IsOnline}" Value="True">
                                                <Setter Property="Fill" Value="#2ECC71"/>
                                                <DataTrigger.EnterActions>
                                                    <BeginStoryboard>
                                                        <Storyboard AutoReverse="True" RepeatBehavior="Forever">
                                                            <DoubleAnimation Storyboard.TargetProperty="Opacity" From="1.0" To="0.2" Duration="0:0:0.5"/>
                                                        </Storyboard>
                                                    </BeginStoryboard>
                                                </DataTrigger.EnterActions>
                                                <DataTrigger.ExitActions>
                                                    <BeginStoryboard>
                                                        <Storyboard>
                                                            <DoubleAnimation Storyboard.TargetProperty="Opacity" To="1.0" Duration="0:0:0"/>
                                                        </Storyboard>
                                                    </BeginStoryboard>
                                                </DataTrigger.ExitActions>
                                            </DataTrigger>
                                        </Style.Triggers>
                                    </Style>
                                </Ellipse.Style>
                            </Ellipse>
                        </DataTemplate>
                    </DataGridTemplateColumn.CellTemplate>
                </DataGridTemplateColumn>
                <DataGridTextColumn Header="Client IP" Binding="{Binding ClientIP}" Width="Auto"/>
                <DataGridTextColumn Header="Ping" Binding="{Binding Ping}" Width="Auto"/>
                <DataGridTextColumn Header="WinRM" Binding="{Binding WinRM}" Width="Auto"/>
                <DataGridTextColumn Header="Computer Name" Binding="{Binding ComputerName}" Width="Auto"/>
                <DataGridTextColumn Header="User" Binding="{Binding Username}" Width="Auto"/>
                <DataGridTextColumn Header="OS" Binding="{Binding OS}" Width="Auto"/>
                <DataGridTextColumn Header="CPU" Binding="{Binding CPU}" Width="Auto"/>
                <DataGridTextColumn Header="RAM" Binding="{Binding RAM}" Width="Auto"/>
                <DataGridTextColumn Header="GPU" Binding="{Binding GPU}" Width="Auto"/>
                <DataGridTextColumn Header="Disk Info" Binding="{Binding DiskInfo}" Width="Auto"/>
                <DataGridTextColumn Header="MAC" Binding="{Binding PC_MAC}" Width="Auto"/>
                <DataGridTextColumn Header="Ports" Binding="{Binding OpenPorts}" Width="Auto"/>
                <DataGridTextColumn Header="Manufacturer" Binding="{Binding Manufacturer}" Width="Auto"/>
                <DataGridTextColumn Header="Switch Name" Binding="{Binding SwitchName}" Width="Auto"/>
                <DataGridTextColumn Header="Port" Binding="{Binding Port}" Width="Auto"/>
                <DataGridTextColumn Header="VLAN" Binding="{Binding VLAN}" Width="Auto"/>
                <DataGridTextColumn Header="Uptime" Binding="{Binding Uptime}" Width="Auto"/>
                <DataGridTextColumn Header="Timestamp" Binding="{Binding TimeStamp}" Width="Auto"/>
            </DataGrid.Columns>
        </DataGrid>

        <!-- Satır 6: Export CSV -->
        <StackPanel Grid.Row="6" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
            <Button Name="BtnRaporAc" Content="Export CSV" Width="140" Height="28" IsEnabled="False"/>
        </StackPanel>
    </Grid>
</Window>
"@

$reader = (New-Object System.Xml.XmlNodeReader $xaml)
$window = [Windows.Markup.XamlReader]::Load($reader)

# Simge durumundan çıkarıldığında pencereyi anında öne getiren Hook
$window.Add_StateChanged({
    if ($window.WindowState -eq [System.Windows.WindowState]::Normal) {
        $window.Activate()
        $window.Topmost = $true
        $window.Topmost = $false
        $window.Focus()
    }
})

# Menü Elemanlarını Bağla
$MenuFile          = $window.FindName("MenuFile")
$MenuSaveList      = $window.FindName("MenuSaveList")
$MenuLoadList      = $window.FindName("MenuLoadList")
$MenuHelp          = $window.FindName("MenuHelp")
$MenuHowToUse      = $window.FindName("MenuHowToUse")

# Arayüz Elemanlarını Bağla
$LblTarget         = $window.FindName("LblTarget")
$TxtHedef          = $window.FindName("TxtHedef")
$BtnMyNetwork      = $window.FindName("BtnMyNetwork")
$BtnBaslat         = $window.FindName("BtnBaslat")
$BtnRaporAc        = $window.FindName("BtnRaporAc")
$TxtStatus         = $window.FindName("TxtStatus")
$TxtFinished       = $window.FindName("TxtFinished")
$ProgBar           = $window.FindName("ProgBar")
$ChkKapali         = $window.FindName("ChkKapali")

# Dashboard Kart Elemanları (6 Kart)
$LblDashTotal      = $window.FindName("LblDashTotal")
$TxtDashTotal      = $window.FindName("TxtDashTotal")
$LblDashOnline     = $window.FindName("LblDashOnline")
$TxtDashOnline     = $window.FindName("TxtDashOnline")
$LblDashWinRM      = $window.FindName("LblDashWinRM")
$TxtDashWinRM      = $window.FindName("TxtDashWinRM")
$LblDashLLDP       = $window.FindName("LblDashLLDP")
$TxtDashLLDP       = $window.FindName("TxtDashLLDP")
$LblDashFirewall   = $window.FindName("LblDashFirewall")
$TxtDashFirewall   = $window.FindName("TxtDashFirewall")
$LblDashPDU        = $window.FindName("LblDashPDU")
$TxtDashPDU        = $window.FindName("TxtDashPDU")
$LblDashPrinter    = $window.FindName("LblDashPrinter")
$TxtDashPrinter    = $window.FindName("TxtDashPrinter")
$LblDashWeb        = $window.FindName("LblDashWeb")
$TxtDashWeb        = $window.FindName("TxtDashWeb")

# Port & Pop-up Elemanları
$BtnProtocols      = $window.FindName("BtnProtocols")
$PopProtocols      = $window.FindName("PopProtocols")
$ChkProtLLDP       = $window.FindName("ChkProtLLDP")
$ChkProtTraceRoute = $window.FindName("ChkProtTraceRoute")
$ChkProtHTTP       = $window.FindName("ChkProtHTTP")
$ChkProtHTTPS      = $window.FindName("ChkProtHTTPS")
$ChkProtSSH        = $window.FindName("ChkProtSSH")
$ChkProtTelnet     = $window.FindName("ChkProtTelnet")
$ChkProtSIP        = $window.FindName("ChkProtSIP")
$ChkProtNetBIOS    = $window.FindName("ChkProtNetBIOS")
$ChkProtRDP        = $window.FindName("ChkProtRDP")
$LblCustomPort     = $window.FindName("LblCustomPort")
$TxtCustomPort     = $window.FindName("TxtCustomPort")

$MenuLang          = $window.FindName("MenuLang")
$MenuLangEN        = $window.FindName("MenuLangEN")
$MenuLangTR        = $window.FindName("MenuLangTR")
$BtnDur            = $window.FindName("BtnDur")
$LblSearch         = $window.FindName("LblSearch")
$TxtSearch         = $window.FindName("TxtSearch")
$GridResults       = $window.FindName("GridResults")

# ContextMenu Elemanlarını Bağla
$CmSystemDetails   = $window.FindName("CmSystemDetails")
$CmRdp             = $window.FindName("CmRdp")
$CmOpenC           = $window.FindName("CmOpenC")
$CmOpenWeb         = $window.FindName("CmOpenWeb")
$CmLivePing        = $window.FindName("CmLivePing")
$CmWoL             = $window.FindName("CmWoL")
$CmCopyIp          = $window.FindName("CmCopyIp")
$CmCopyName        = $window.FindName("CmCopyName")
$CmCopyMac         = $window.FindName("CmCopyMac")

$ObservableCollection = New-Object System.Collections.ObjectModel.ObservableCollection[PSObject]
if ($GridResults) { $GridResults.ItemsSource = $ObservableCollection }

# Dynamic UI Text Setter Function
function Set-Language {
    $L = Get-CurrentLang

    if ($MenuFile)          { $MenuFile.Header          = $L.MenuFile }
    if ($MenuSaveList)      { $MenuSaveList.Header      = $L.MenuSaveList }
    if ($MenuLoadList)      { $MenuLoadList.Header      = $L.MenuLoadList }
    if ($MenuHelp)          { $MenuHelp.Header          = $L.MenuHelp }
    if ($MenuHowToUse)      { $MenuHowToUse.Header      = $L.MenuHowToUse }

    if ($LblTarget)         { $LblTarget.Text           = $L.LblTarget }
    if ($BtnMyNetwork)      { $BtnMyNetwork.Content     = $L.BtnMyNetwork }
    if ($BtnBaslat)         { $BtnBaslat.Content        = $L.BtnStart }
    if ($ChkKapali)         { $ChkKapali.Content        = $L.ChkOffline }
    if ($BtnProtocols)      { $BtnProtocols.Content     = $L.BtnProtocols }
    if ($ChkProtLLDP)       { $ChkProtLLDP.Content      = $L.ChkProtLLDP }
    if ($ChkProtTraceRoute) { $ChkProtTraceRoute.Content = $L.ChkProtTraceRoute }
    if ($LblCustomPort)     { $LblCustomPort.Text       = $L.LblCustomPort }
    if ($TxtFinished)       { $TxtFinished.Text         = $L.Finished }
    if ($LblSearch)         { $LblSearch.Text           = $L.LblSearch }
    if ($BtnRaporAc)        { $BtnRaporAc.Content       = $L.BtnExportCSV }
    if ($TxtStatus -and $MasterList.Count -eq 0) { $TxtStatus.Text = $L.StatusReady }

    # Dashboard Kart Başlıkları
    if ($LblDashTotal)      { $LblDashTotal.Text        = $L.DashTotal }
    if ($LblDashOnline)     { $LblDashOnline.Text       = $L.DashOnline }
    if ($LblDashWinRM)      { $LblDashWinRM.Text        = $L.DashWinRM }
    if ($LblDashLLDP)       { $LblDashLLDP.Text         = $L.DashLLDP }
    if ($LblDashFirewall)   { $LblDashFirewall.Text     = $L.DashFirewall }
    if ($LblDashPDU)        { $LblDashPDU.Text          = $L.DashPDU }
	if ($LblDashPrinter)    { $LblDashPrinter.Text      = $L.DashPrinter }
    if ($LblDashWeb)        { $LblDashWeb.Text          = $L.DashWeb }

	# DataGrid Headers (19 Kolon)
    if ($GridResults -and $GridResults.Columns.Count -ge 19) {
        $GridResults.Columns[0].Header  = $L.ColStatus
        $GridResults.Columns[1].Header  = $L.ColClientIP
        $GridResults.Columns[2].Header  = $L.ColPing
        $GridResults.Columns[3].Header  = $L.ColWinRM
        $GridResults.Columns[4].Header  = $L.ColCompName
        $GridResults.Columns[5].Header  = $L.ColUser
        $GridResults.Columns[6].Header  = $L.ColOS
        $GridResults.Columns[7].Header  = $L.ColCPU
        $GridResults.Columns[8].Header  = $L.ColRAM
        $GridResults.Columns[9].Header  = $L.ColGPU
        $GridResults.Columns[10].Header = $L.ColDisk
        $GridResults.Columns[11].Header = $L.ColMAC
        $GridResults.Columns[12].Header = $L.ColOpenPorts
        $GridResults.Columns[13].Header = $L.ColManufacturer
        $GridResults.Columns[14].Header = $L.ColSwitch
        $GridResults.Columns[15].Header = $L.ColPort
        $GridResults.Columns[16].Header = $L.ColVLAN
        $GridResults.Columns[17].Header = $L.ColUptime
        $GridResults.Columns[18].Header = $L.ColTime
    }

    # Context Menu Headers
    if ($CmSystemDetails){ $CmSystemDetails.Header = $L.CmSystemDetails }
    if ($CmRdp)          { $CmRdp.Header          = $L.CmRdp }
    if ($CmOpenC)        { $CmOpenC.Header        = $L.CmOpenC }
    if ($CmOpenWeb)      { $CmOpenWeb.Header      = $L.CmOpenWeb }
    if ($CmLivePing)     { $CmLivePing.Header     = $L.CmLivePing }
    if ($CmWoL)          { $CmWoL.Header          = $L.CmWoL }
    if ($CmCopyIp)       { $CmCopyIp.Header       = $L.CmCopyIp }
    if ($CmCopyName)     { $CmCopyName.Header     = $L.CmCopyName }
    if ($CmCopyMac)      { $CmCopyMac.Header      = $L.CmCopyMac }

    Update-UI
}

if ($MenuLangEN) {
    $MenuLangEN.Add_Click({
        $MenuLangEN.IsChecked = $true
        $MenuLangTR.IsChecked = $false
        Set-Language
    })
}
if ($MenuLangTR) {
    $MenuLangTR.Add_Click({
        $MenuLangTR.IsChecked = $true
        $MenuLangEN.IsChecked = $false
        Set-Language
    })
}

if ($BtnDur) {
    $BtnDur.Add_Click({
        $script:CancelScan = $true
        $BtnDur.IsEnabled = $false
        $TxtStatus.Text = "Canceling scan, please wait..."
        $TxtStatus.Foreground = [System.Windows.Media.Brushes]::Crimson
        Update-UI
    })
}

# My Network Butonu Tetikleyicisi
if ($BtnMyNetwork) {
    $BtnMyNetwork.Add_Click({
        try {
            $connectedIfIndexes = (Get-NetAdapter | Where-Object { 
                $_.Status -eq 'Up' -and $_.MediaConnectionState -ne 'Disconnected' 
            }).InterfaceIndex

            $localIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { 
                $_.InterfaceIndex -in $connectedIfIndexes -and 
                $_.IPAddress -notlike "169.254*" -and 
                $_.IPAddress -notlike "127.*" 
            } | Select-Object -First 1).IPAddress

            if ($localIP) {
                $octets = $localIP -split '\.'
                if ($octets.Count -eq 4) {
                    $subnet = "$($octets[0]).$($octets[1]).$($octets[2])"
                    $TxtHedef.Text = $subnet
                }
            }
        } catch {}
    })
}

# Port Pop-up Tetikleyicisi
if ($BtnProtocols -and $PopProtocols) {
    $BtnProtocols.Add_Click({
        $PopProtocols.IsOpen = $BtnProtocols.IsChecked
    })
}

# =====================================================================
# 6. ÜST MENÜ (FILE & HELP) MANTIĞI
# =====================================================================
if ($MenuSaveList) {
    $MenuSaveList.Add_Click({
        $sfd = New-Object Microsoft.Win32.SaveFileDialog
        $sfd.Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
        $sfd.FileName = "LokiPing_IP_Ranges.txt"
        if ($sfd.ShowDialog() -eq $true) {
            Set-Content -Path $sfd.FileName -Value $TxtHedef.Text -Encoding UTF8
        }
    })
}

if ($MenuLoadList) {
    $MenuLoadList.Add_Click({
        $ofd = New-Object Microsoft.Win32.OpenFileDialog
        $ofd.Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
        if ($ofd.ShowDialog() -eq $true) {
            $content = Get-Content -Path $ofd.FileName -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($content)) {
                $TxtHedef.Text = $content.Trim()
            }
        }
    })
}

if ($MenuHowToUse) {
    $MenuHowToUse.Add_Click({
        $L = Get-CurrentLang
        [System.Windows.MessageBox]::Show($L.HelpText, $L.HelpTitle, "OK", "Information")
    })
}

# Dinamik Filtreleme, Canlı Arama ve DASHBOARD Senkronizasyonu
function Refresh-GridAndReport {
    $ObservableCollection.Clear()
    $filterText = if ($TxtSearch) { $TxtSearch.Text.Trim().ToLower() } else { "" }

    $FilteredList = $MasterList | Where-Object { 
        ($_.IsOnline -or $ChkKapali.IsChecked) -and
        ([string]::IsNullOrWhiteSpace($filterText) -or 
         ($_.ClientIP -and $_.ClientIP.ToLower().Contains($filterText)) -or 
         ($_.ComputerName -and $_.ComputerName.ToLower().Contains($filterText)) -or 
         ($_.Username -and $_.Username.ToLower().Contains($filterText)) -or 
         ($_.OS -and $_.OS.ToLower().Contains($filterText)) -or 
         ($_.CPU -and $_.CPU.ToLower().Contains($filterText)) -or 
         ($_.Manufacturer -and $_.Manufacturer.ToLower().Contains($filterText)) -or 
         ($_.SwitchName -and $_.SwitchName.ToLower().Contains($filterText)) -or 
         ($_.OpenPorts -and $_.OpenPorts.ToLower().Contains($filterText)))
    }
    
    foreach ($item in $FilteredList) {
        $ObservableCollection.Add($item)
    }
    
    # Dashboard Kartlarını Canlı Güncelleme
    $L = Get-CurrentLang
    if ($TxtDashTotal)  { $TxtDashTotal.Text  = [string](@($FilteredList).Count) }
    if ($TxtDashOnline) { $TxtDashOnline.Text = [string](@($FilteredList | Where-Object { $_.IsOnline -eq $true }).Count) }
    if ($TxtDashWinRM)  { $TxtDashWinRM.Text  = [string](@($FilteredList | Where-Object { $_.WinRM -eq $L.WinRMOpen }).Count) }
    
    # 1. Switch Tespiti
    if ($TxtDashLLDP)   { 
        $TxtDashLLDP.Text   = [string](@($FilteredList | Where-Object { 
            ($_.SwitchName -and $_.SwitchName -ne "-" -and 
             $_.SwitchName -ne $L.LLDPUnselected -and 
             $_.SwitchName -ne $L.LLDPSkipped -and 
             $_.SwitchName -ne $L.LLDPErr -and 
             $_.SwitchName -ne $L.NoLLDP -and
             $_.SwitchName -ne $L.NoLLDPWifi) -or
            ($_.ComputerName -and $_.ComputerName -match '(?i)Switch|PowerConnect|Router|Bridge') -or
            ($_.Manufacturer -and $_.Manufacturer -match '(?i)PowerConnect|Switch|Cisco|MikroTik|ProCurve|Aruba')
        }).Count)
    }

    # 2. Firewall / Fortigate Tespiti
    if ($TxtDashFirewall) {
        $TxtDashFirewall.Text = [string](@($FilteredList | Where-Object {
            ($_.Manufacturer -and $_.Manufacturer -match '(?i)Forti|Firewall|PaloAlto|CheckPoint|Sophos|PFsense|OPNsense') -or 
            ($_.ComputerName -and $_.ComputerName -match '(?i)Forti|Firewall|PaloAlto|CheckPoint|Sophos|PFsense|OPNsense') -or 
            ($_.OpenPorts -and $_.OpenPorts -match '(?i)Forti|Firewall')
        }).Count)
    }

    # 3. PDU Tespiti
    if ($TxtDashPDU) {
        $TxtDashPDU.Text = [string](@($FilteredList | Where-Object {
            ($_.Manufacturer -and $_.Manufacturer -match '(?i)PDU|Vertiv|Raritan|Eaton|Tripp|APC|CyberPower') -or 
            ($_.ComputerName -and $_.ComputerName -match '(?i)PDU|Vertiv|Raritan|Eaton')
        }).Count)
    }
	
	# 4. Printer, Telefon ve Mobil Cihaz Tespiti
    if ($TxtDashPrinter) {
        $TxtDashPrinter.Text = [string](@($FilteredList | Where-Object {
            ($_.ComputerName -and $_.ComputerName -eq $L.PrinterOther) -or
            ($_.Manufacturer -and $_.Manufacturer -match '(?i)HP Printer|Lexmark|Xerox|Canon|Epson|Brother|Ricoh|Kyocera|Polycom|Yealink|Grandstream|Avaya|Apple|Samsung')
        }).Count)
    }

    # 5. Web Arayüzü (HTTP/HTTPS) Tespiti
    if ($TxtDashWeb) {
        $TxtDashWeb.Text = [string](@($FilteredList | Where-Object {
            $_.OpenPorts -and ($_.OpenPorts -like "*HTTP(80)*" -or $_.OpenPorts -like "*HTTPS(443)*")
        }).Count)
    }

    if ($GridResults) { $GridResults.Items.Refresh() }
    Update-UI

    if ($MasterList.Count -gt 0) {
        $FilteredList | Select-Object ClientIP, Ping, WinRM, ComputerName, Username, OS, CPU, RAM, GPU, DiskInfo, PC_MAC, OpenPorts, Manufacturer, SwitchName, Port, VLAN, Uptime, TimeStamp, DeviceID, ProductID, OSVersion, OSBuild, InstallDate | 
            Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8 -Force
    }
}

if ($ChkKapali) {
    $ChkKapali.Add_Click({
        Refresh-GridAndReport
    })
}

if ($TxtSearch) {
    $TxtSearch.Add_TextChanged({
        Refresh-GridAndReport
    })
}

if ($TxtHedef) {
    $TxtHedef.Add_TextChanged({
        $input = $TxtHedef.Text.Trim()
        
        # Sadece tek bir CIDR ifadesi girilmişse canlı göster
        if ($input -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
            $cidrInfo = Get-CIDRRange -CIDR $input
            if ($cidrInfo) {
                $TxtStatus.Text = "CIDR IP Range: $($cidrInfo.StartIP) - $($cidrInfo.EndIP) , $($cidrInfo.Count) IP"
                $TxtStatus.Foreground = [System.Windows.Media.Brushes]::MediumBlue
            }
        } else {
            if ($MasterList.Count -eq 0 -and $TxtStatus.Text -like "CIDR*") {
                $L = Get-CurrentLang
                $TxtStatus.Text = $L.StatusReady
                $TxtStatus.Foreground = [System.Windows.Media.Brushes]::Gray
            }
        }
    })
}

# =====================================================================
# 7. SAĞ TIK MENÜSÜ (CONTEXT MENU) VE DETAY PENCERESİ FONKSİYONLARI
# =====================================================================
if ($CmSystemDetails) {
    $CmSystemDetails.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -eq $selected) { return }

        $L = Get-CurrentLang
        $detailText = @"
=================================================================
                  LOKIPING SYSTEM & HARDWARE DETAILS
=================================================================
Cihaz Adı (Device Name)       : $($selected.ComputerName)
Client IP Adresi             : $($selected.ClientIP)
Ping Durumu                  : $($selected.Ping)
WinRM Durumu                 : $($selected.WinRM)
MAC Adresi (Physical)        : $($selected.PC_MAC)
Üretici & Model              : $($selected.Manufacturer)
Çalışma Süresi (Uptime)      : $($selected.Uptime)

-----------------------------------------------------------------
DONANIM BİLGİLERİ (HARDWARE)
-----------------------------------------------------------------
İşlemci (CPU)                : $($selected.CPU)
Takılı RAM                   : $($selected.RAM)
Grafik Kartı (GPU)           : $($selected.GPU)
Disk Sürücüleri              : $($selected.DiskInfo)

-----------------------------------------------------------------
İŞLETİM SİSTEMİ & LİSANS (OS & SYSTEM)
-----------------------------------------------------------------
Edisyon                      : $($selected.OS)
Sürüm (Version)              : $($selected.OSVersion)
İS Derlemesi (Build)         : $($selected.OSBuild)
Yüklenme Tarihi              : $($selected.InstallDate)
Sistem Türü                  : $($selected.SystemType)
Cihaz Kimliği (UUID)         : $($selected.DeviceID)
Ürün Kimliği (Product ID)    : $($selected.ProductID)
Aktif Kullanıcı              : $($selected.Username)
=================================================================
"@

[xml]$detailXaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Title="System Details - $($selected.ComputerName)" Height="520" Width="680" 
        WindowStartupLocation="CenterOwner" ResizeMode="NoResize" Background="#F9F9F9">
    <Grid Margin="15">
        <Grid.RowDefinitions>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <TextBox Grid.Row="0" Name="TxtDetails" FontFamily="Consolas" FontSize="12" 
                 IsReadOnly="True" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" 
                 Padding="10" Background="White" BorderBrush="#CCCCCC"/>
        <Button Grid.Row="1" Name="BtnClose" Content="OK" Width="100" Height="28" HorizontalAlignment="Right" Margin="0,12,0,0"/>
    </Grid>
</Window>
"@
        $dReader = New-Object System.Xml.XmlNodeReader $detailXaml
        $dWin = [Windows.Markup.XamlReader]::Load($dReader)
        $dWin.Owner = $window
        
        $txtBox = $dWin.FindName("TxtDetails")
        $btnClose = $dWin.FindName("BtnClose")
        
        if ($txtBox) { $txtBox.Text = $detailText }
        if ($btnClose) { $btnClose.Add_Click({ $dWin.Close() }) }
        
        $dWin.ShowDialog() | Out-Null
    })
}

if ($CmRdp) {
    $CmRdp.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ClientIP -and $selected.ClientIP -ne "-") {
            Start-Process -FilePath "mstsc.exe" -ArgumentList "/v:$($selected.ClientIP)" -ErrorAction SilentlyContinue
        }
    })
}

if ($CmOpenC) {
    $CmOpenC.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ClientIP -and $selected.ClientIP -ne "-") {
            Start-Process -FilePath "explorer.exe" -ArgumentList "\\$($selected.ClientIP)\c$" -ErrorAction SilentlyContinue
        }
    })
}

if ($CmOpenWeb) {
    $CmOpenWeb.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ClientIP -and $selected.ClientIP -ne "-") {
            Start-Process -FilePath "http://$($selected.ClientIP)" -ErrorAction SilentlyContinue
        }
    })
}

if ($CmLivePing) {
    $CmLivePing.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ClientIP -and $selected.ClientIP -ne "-") {
            Start-Process -FilePath "cmd.exe" -ArgumentList "/c ping $($selected.ClientIP) -t" -ErrorAction SilentlyContinue
        }
    })
}

if ($CmWoL) {
    $CmWoL.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.PC_MAC -and $selected.PC_MAC -match '([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})') {
            $success = Send-WoLPacket -MacAddress $selected.PC_MAC
            if ($success) {
                $L = Get-CurrentLang
                [System.Windows.MessageBox]::Show("Magic Packet sent to MAC: $($selected.PC_MAC)", "Wake-on-LAN", "OK", "Information")
            }
        }
    })
}

if ($CmCopyIp) {
    $CmCopyIp.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ClientIP -and $selected.ClientIP -ne "-") {
            [Windows.Clipboard]::SetText($selected.ClientIP)
        }
    })
}

if ($CmCopyName) {
    $CmCopyName.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.ComputerName -and $selected.ComputerName -ne "-") {
            [Windows.Clipboard]::SetText($selected.ComputerName)
        }
    })
}

if ($CmCopyMac) {
    $CmCopyMac.Add_Click({
        $selected = $GridResults.SelectedItem
        if ($null -ne $selected -and $selected.PC_MAC -and $selected.PC_MAC -ne "-") {
            [Windows.Clipboard]::SetText($selected.PC_MAC)
        }
    })
}

# =====================================================================
# 8. TARAMA MANTIĞI VE ETKİNLİKLER
# =====================================================================
if ($BtnBaslat) {
    $BtnBaslat.Add_Click({
        $script:CancelScan = $false
		$L = Get-CurrentLang
        $RawInput = $TxtHedef.Text.Trim()
        
        if ([string]::IsNullOrWhiteSpace($RawInput)) {
            [System.Windows.MessageBox]::Show($L.ErrNoInput, $L.WarnTitle, "OK", "Warning")
            return
        }

		# ÇOKLU IP, BLOK, FQDN VE ARALIKLARI ÇÖZÜMLEME
        $TargetIPs = @()
        $InputItems = $RawInput -split '[,; ]+' | Where-Object { $_ -match '\S' }

		foreach ($Item in $InputItems) {
            $CleanItem = $Item.Trim()

            # Format 1: 192.168.50.100-150 (3 Nokta + Aralık)
            if ($CleanItem -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})$') {
                $Prefix = $Matches[1]
                $Start  = [int]$Matches[2]
                $End    = [int]$Matches[3]
                if ($Start -gt $End) { $tmp = $Start; $Start = $End; $End = $tmp }
                $Start..$End | ForEach-Object { $TargetIPs += "$Prefix.$_" }
            }
            # Format 2: 192.168.50.100-192.168.50.150 (Tam IP Aralığı)
            elseif ($CleanItem -match '^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})$') {
                $Prefix1 = $Matches[1]
                $Start   = [int]$Matches[2]
                $Prefix2 = $Matches[3]
                $End     = [int]$Matches[4]
                if ($Prefix1 -eq $Prefix2) {
                    if ($Start -gt $End) { $tmp = $Start; $Start = $End; $End = $tmp }
                    $Start..$End | ForEach-Object { $TargetIPs += "$Prefix1.$_" }
                }
            }
            # Format 3: YENİ EKLENEN CIDR DESTEĞİ (Örn: 192.168.50.50/29)
            elseif ($CleanItem -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(\d{1,2})$') {
                $cidrInfo = Get-CIDRRange -CIDR $CleanItem
                if ($cidrInfo) {
                    for ([uint32]$i = $cidrInfo.StartInt; $i -le $cidrInfo.EndInt; $i++) {
                        $b = [System.BitConverter]::GetBytes($i)
                        [Array]::Reverse($b)
                        $TargetIPs += ([System.Net.IPAddress]$b).ToString()
                    }
                }
            }
            # Format 4: Tam IP Adresi (Örn: 192.168.50.50)
            elseif ($CleanItem -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                $TargetIPs += $CleanItem
            }
            # Format 5: 3 Oktetli C Sınıfı Ağ Bloğu (Örn: 192.168.50)
            elseif ($CleanItem -match '^\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                1..254 | ForEach-Object { $TargetIPs += "$CleanItem.$_" }
            }
            # Format 6: FQDN veya Hostname (Örn: portal.dogasigorta.com veya PC-NAME)
            else {
                try {
                    # DNS sorgusu ile FQDN'den IPv4 adresini anında bul
                    $DnsResult = [System.Net.Dns]::GetHostAddresses($CleanItem) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
                    if ($DnsResult) {
                        $TargetIPs += $DnsResult.IPAddressToString
                    }
                } catch {
                    # Eğer DNS'te de böyle bir kayıt yoksa (yanlış yazıldıysa) pas geç
                }
            }
        }

        $TargetIPs = @($TargetIPs | Select-Object -Unique)
        $TotalCount = $TargetIPs.Count

        if ($TotalCount -eq 0) {
            [System.Windows.MessageBox]::Show($L.ErrNoValidFormat, $L.ErrTitle, "OK", "Error")
            return
        }

        # Temizlik ve Arayüzü Hazırlama
        $ObservableCollection.Clear()
        $MasterList.Clear()
        if (Test-Path -Path $ReportPath) { Remove-Item -Path $ReportPath -Force }
        
        $BtnBaslat.IsEnabled = $false
		$BtnDur.IsEnabled = $true
        $BtnMyNetwork.IsEnabled = $false
        $BtnRaporAc.IsEnabled = $false
        $ChkKapali.IsEnabled = $false
        $BtnProtocols.IsEnabled = $false
		$MenuLangEN.IsEnabled = $false
        $MenuLangTR.IsEnabled = $false
        
        $TxtFinished.Visibility = "Collapsed"
        $ProgBar.Visibility = "Visible"
        $ProgBar.Foreground = [System.Windows.Media.Brushes]::DarkOrange
        $ProgBar.Value = 0

        $ScannedCount = 0

        foreach ($IP in $TargetIPs) {
            if ($script:CancelScan) { break }
			$L = Get-CurrentLang
            $ScannedCount++
            $Percent = [math]::Floor(($ScannedCount / $TotalCount) * 100)
            
            $ProgBar.Value = $Percent
            $TxtStatus.Foreground = [System.Windows.Media.Brushes]::DarkOrange
            $TxtStatus.Text = $L.StatusScanning -f $Percent, $ScannedCount, $TotalCount, $IP
            Update-UI

            # Hızlı .NET Ping Kontrolü
            $PingOK = $false
            try {
                $p = New-Object System.Net.NetworkInformation.Ping
                $reply = $p.Send($IP, 200)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $PingOK = $true
                }
            } catch {}

$WinRM_Open = $false
            try {
                $tcpClient = New-Object System.Net.Sockets.TcpClient
                $connectTask = $tcpClient.ConnectAsync($IP, 5985)
                if ($connectTask.Wait(150)) {
                    if ($tcpClient.Connected) { $WinRM_Open = $true }
                }
                $tcpClient.Close()
            } catch {}

            # FİX: PORT TARAMASINI IsOnline KONTROLÜNDEN ÖNCE YAPIYORUZ
            # (Ping/WinRM kapalı olsa bile FQDN'in portu açık olabilir)
            $DetectedPorts = @()

            if ($ChkProtHTTP.IsChecked -and (Test-FastPort -IP $IP -Port 80))       { $DetectedPorts += "HTTP(80)" }
            if ($ChkProtHTTPS.IsChecked -and (Test-FastPort -IP $IP -Port 443))    { $DetectedPorts += "HTTPS(443)" }
            if ($ChkProtSSH.IsChecked -and (Test-FastPort -IP $IP -Port 22))        { $DetectedPorts += "SSH(22)" }
            if ($ChkProtTelnet.IsChecked -and (Test-FastPort -IP $IP -Port 23))     { $DetectedPorts += "Telnet(23)" }
            if ($ChkProtSIP -and $ChkProtSIP.IsChecked -and (Test-FastPort -IP $IP -Port 5060)) { $DetectedPorts += "SIP(5060)" }
            if ($ChkProtNetBIOS.IsChecked) {
                if ((Test-FastPort -IP $IP -Port 445) -or (Test-FastPort -IP $IP -Port 139)) {
                    $nbGroup = Get-FastNetBIOSGroup -IP $IP
                    if ($nbGroup) {
                        $DetectedPorts += "NetBIOS($nbGroup)"
                    } else {
                        $DetectedPorts += "NetBIOS(Active)"
                    }
                }
            }

            if ($ChkProtRDP.IsChecked -and (Test-FastPort -IP $IP -Port 3389))     { $DetectedPorts += "RDP(3389)" }

            if (-not [string]::IsNullOrWhiteSpace($TxtCustomPort.Text)) {
                $customPortNum = 0
                if ([int]::TryParse($TxtCustomPort.Text.Trim(), [ref]$customPortNum)) {
                    if (Test-FastPort -IP $IP -Port $customPortNum) {
                        $DetectedPorts += "Port($customPortNum)"
                    }
                }
            }

            if ($ChkProtTraceRoute -and $ChkProtTraceRoute.IsChecked) {
                $traceHops = Get-FastTraceRoute -IP $IP
                if ($traceHops) {
                    $DetectedPorts += "Trace($traceHops)"
                }
            }

            # WinRM Kapalı ise Switch/Ağ Cihazı/Dış FQDN Yönetim Portlarını Otomatik Kontrol Et
            if (-not $WinRM_Open) {
                if (-not $ChkProtHTTP.IsChecked -and (Test-FastPort -IP $IP -Port 80))     { $DetectedPorts += "HTTP(80)" }
                if (-not $ChkProtHTTPS.IsChecked -and (Test-FastPort -IP $IP -Port 443))  { $DetectedPorts += "HTTPS(443)" }
                if (-not $ChkProtSSH.IsChecked -and (Test-FastPort -IP $IP -Port 22))      { $DetectedPorts += "SSH(22)" }
                if (-not $ChkProtTelnet.IsChecked -and (Test-FastPort -IP $IP -Port 23))   { $DetectedPorts += "Telnet(23)" }
                if (Test-FastPort -IP $IP -Port 161 -TimeoutMs 100)                        { $DetectedPorts += "SNMP(161)" }
            }

            # FİX: CİHAZIN ONLİNE OLMA ŞARTINI GENİŞLETTİK 
            # (Ping kapalı olsa bile herhangi bir portu açıksa Online kabul edilir)
            $IsOnline = ($PingOK -or $WinRM_Open -or ($DetectedPorts.Count -gt 0))

            if ($IsOnline) {
                $OpenPortsStr = if ($DetectedPorts.Count -gt 0) { $DetectedPorts -join ", " } else { "-" }

                # SendARP API ile Anında MAC ve Üretici Çözümleme
                $FastMac = [IpHlpApi]::GetMac($IP)
                $InitialMac = if ($FastMac) { $FastMac } else { "-" }
                $InitialMfg = if ($FastMac) { Get-ManufacturerFromMAC -Mac $FastMac } else { "-" }

                # Hızlı DNS İsmi Çözümlemesi
                $FastHost = Get-FastHostName -IP $IP
                $ResolvedName = if ($FastHost -and $FastHost -ne "DNS Record Missing") { $FastHost } else { $L.Querying }

                $PCInfo = [PSCustomObject]@{
                    ClientIP     = $IP
                    Ping         = if ($PingOK) { $L.PingOpen } else { $L.PingClosed }
                    WinRM        = if ($WinRM_Open) { $L.WinRMOpen } else { $L.WinRMClosed }
                    ComputerName = $ResolvedName
                    Username     = "-"
                    OS           = "-"
                    CPU          = "-"
                    RAM          = "-"
                    GPU          = "-"
                    DiskInfo     = "-"
                    PC_MAC       = $InitialMac
                    OpenPorts    = $OpenPortsStr
                    Manufacturer = $InitialMfg
                    SwitchName   = "-"
                    Port         = "-"
                    VLAN         = "-"
                    Uptime       = "-"
                    TimeStamp    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                    DeviceID     = "-"
                    ProductID    = "-"
                    OSVersion    = "-"
                    OSBuild      = "-"
                    InstallDate  = "-"
                    SystemType   = "-"
                    IsOnline     = $true
                }

                $MasterList.Add($PCInfo)

                if ($WinRM_Open) {
                    # ULTRA HIZLI VE DOĞRUDAN CIM SORGULARI (Windows PC)
                    $cimSession = $null
                    try {
                        $cimSession = New-CimSession -ComputerName $IP -OperationTimeoutSec 5 -ErrorAction Stop

                        # A. İşlemci (CPU)
                        try {
                            $cpuObj = Get-CimInstance -CimSession $cimSession -ClassName Win32_Processor -OperationTimeoutSec 2 -ErrorAction SilentlyContinue | Select-Object -First 1
                            if ($cpuObj -and $cpuObj.Name) { $PCInfo.CPU = $cpuObj.Name.Trim() }
                        } catch {}

                        # B. RAM, Marka Model ve Doğrudan Hostname
                        try {
                            $csObj = Get-CimInstance -CimSession $cimSession -ClassName Win32_ComputerSystem -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                            if ($csObj) {
                                # HOSTNAME FİX (DNS gecikmesi / yokluğu durumunda doğrudan WMI'dan makine adını al)
                                if ($csObj.Name) { $PCInfo.ComputerName = $csObj.Name }
                                
                                if ($csObj.TotalPhysicalMemory) {
                                    $PCInfo.RAM = "$([math]::Round($csObj.TotalPhysicalMemory / 1GB, 1)) GB"
                                }
                                if ($csObj.Manufacturer -and $csObj.Model) {
                                    $mfg = $csObj.Manufacturer.Trim()
                                    $mdl = $csObj.Model.Trim()
                                    if ($mdl.ToLower().StartsWith($mfg.ToLower())) {
                                        $PCInfo.Manufacturer = $mdl
                                    } else {
                                        $PCInfo.Manufacturer = "$mfg $mdl"
                                    }
                                }
                            }
                        } catch {}

                        # C. İşletim Sistemi ve Uptime (Çalışma Süresi)
                        try {
                            $osObj = Get-CimInstance -CimSession $cimSession -ClassName Win32_OperatingSystem -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                            if ($osObj) {
                                if ($osObj.Caption) { $PCInfo.OS = $osObj.Caption.Replace("Microsoft ", "").Trim() }
                                if ($osObj.Version) { $PCInfo.OSVersion = $osObj.Version }
                                if ($osObj.BuildNumber) { $PCInfo.OSBuild = $osObj.BuildNumber }
                                if ($osObj.OSArchitecture) { $PCInfo.SystemType = $osObj.OSArchitecture }
                                if ($osObj.InstallDate) { $PCInfo.InstallDate = $osObj.InstallDate.ToString("dd.MM.yyyy") }
                                
                                # UPTIME FİX (Hiçbir ekstra ağ isteği yaratmadan OS tablosunun LastBootUpTime verisinden hesaplandı)
                                if ($osObj.LastBootUpTime) {
                                    $uptimeSpan = (Get-Date) - $osObj.LastBootUpTime
                                    $PCInfo.Uptime = "{0}d {1}h {2}m" -f $uptimeSpan.Days, $uptimeSpan.Hours, $uptimeSpan.Minutes
                                }
                            }
                        } catch {}

                        # D. Device ID (UUID)
                        try {
                            $cspObj = Get-CimInstance -CimSession $cimSession -ClassName Win32_ComputerSystemProduct -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                            if ($cspObj -and $cspObj.UUID) { $PCInfo.DeviceID = $cspObj.UUID }
                        } catch {}

                        # E. GPU (Ekran Kartı)
                        try {
                            $gpuObjs = Get-CimInstance -CimSession $cimSession -ClassName Win32_VideoController -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                            if ($gpuObjs) {
                                $gpuNames = ($gpuObjs | Where-Object { $_.Name } | Select-Object -ExpandProperty Name -Unique) -join " / "
                                if (-not [string]::IsNullOrWhiteSpace($gpuNames)) { $PCInfo.GPU = $gpuNames }
                            }
                        } catch {}

                        # F. Disk Bilgileri
                        try {
                            $diskObjs = Get-CimInstance -CimSession $cimSession -ClassName Win32_LogicalDisk -Filter "DriveType=3" -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                            if ($diskObjs) {
                                $disks = $diskObjs | ForEach-Object {
                                    $freeGB = [math]::Round($_.FreeSpace / 1GB, 1)
                                    $sizeGB = [math]::Round($_.Size / 1GB, 1)
                                    "$($_.DeviceID) ${freeGB}GB free / ${sizeGB}GB"
                                }
                                $PCInfo.DiskInfo = $disks -join " | "
                            }
                        } catch {}
						
						# G. MAC Adresi (Eğer ARP ile bulunamadıysa Yedek Olarak WMI'dan Çek)
                        try {
                            if (-not $PCInfo.PC_MAC -or $PCInfo.PC_MAC -eq "-") {
                                $macObj = Get-CimInstance -CimSession $cimSession -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = 'True'" -OperationTimeoutSec 2 -ErrorAction SilentlyContinue | Select-Object -First 1
                                if ($macObj -and $macObj.MACAddress) { 
                                    $PCInfo.PC_MAC = $macObj.MACAddress 
                                }
                            }
                        } catch {}

                    } catch {} finally {
                        if ($cimSession) { Remove-CimSession $cimSession -ErrorAction SilentlyContinue }
                    }

                    if ($PCInfo.Manufacturer -eq "-" -or [string]::IsNullOrWhiteSpace($PCInfo.Manufacturer)) {
                        $PCInfo.Manufacturer = Get-ManufacturerFromMAC -Mac $PCInfo.PC_MAC
                    }

                    # BİREBİR ESKİ LLDP KOD MANTIĞI ENTEGRASYONU
                    if ($ChkProtLLDP.IsChecked) {
                        try {
                            # Eğer DNS ismi yoksa ve Cim sorgusu isim bulamadıysa IP üzerinden devam et
                            $TargetHost = if ($PCInfo.ComputerName -ne "DNS Record Missing" -and $PCInfo.ComputerName -ne $L.Querying) { $PCInfo.ComputerName } else { $IP }
                            $ProtocolData = Invoke-DiscoveryProtocolCapture -ComputerName $TargetHost -Type LLDP -ErrorAction SilentlyContinue | Get-DiscoveryProtocolData
                            if ($ProtocolData) {
                                $PCInfo.SwitchName = if ($ProtocolData.Device) { $ProtocolData.Device } else { "Switch Detected" }
                                $PCInfo.VLAN       = if ($ProtocolData.VLAN) { $ProtocolData.VLAN } else { "-" }
                                if (-not [string]::IsNullOrWhiteSpace($ProtocolData.PortDescription)) { 
                                    $PCInfo.Port = $ProtocolData.PortDescription 
                                } elseif ($ProtocolData.Port) { 
                                    $PCInfo.Port = $ProtocolData.Port 
                                } else {
                                    $PCInfo.Port = "-"
                                }
                            } else {
                                $PCInfo.SwitchName = $L.NoLLDP
                                $PCInfo.Port       = "-"
                                $PCInfo.VLAN       = "-"
                            }
                        } catch {
                            $PCInfo.SwitchName = $L.LLDPErr
                            $PCInfo.Port       = "-"
                            $PCInfo.VLAN       = "-"
                        }
                    } else {
                        $PCInfo.SwitchName = $L.LLDPUnselected
                        $PCInfo.Port       = $L.LLDPUnselected
                        $PCInfo.VLAN       = $L.LLDPUnselected
                    }

					# KULLANICI BİLGİSİ FİX (Tamamen CIM üzerinden, Invoke-Command IP kısıtlamalarına takılmadan)
                    try {
                        $User = $null
                        $csInfo = Get-CimInstance -ComputerName $IP -ClassName Win32_ComputerSystem -OperationTimeoutSec 2 -ErrorAction SilentlyContinue
                        if ($csInfo -and -not [string]::IsNullOrWhiteSpace($csInfo.UserName)) {
                            $User = $csInfo.UserName
                        }

                        if ([string]::IsNullOrWhiteSpace($User)) {
                            try {
                                $expProc = Get-CimInstance -ComputerName $IP -ClassName Win32_Process -Filter "Name='explorer.exe'" -OperationTimeoutSec 2 -ErrorAction SilentlyContinue | Select-Object -First 1
                                if ($expProc) {
                                    $owner = Invoke-CimMethod -InputObject $expProc -MethodName GetOwner -ErrorAction SilentlyContinue
                                    if ($owner -and $owner.User) {
                                        if (-not [string]::IsNullOrWhiteSpace($owner.Domain)) {
                                            $User = "$($owner.Domain)\$($owner.User)"
                                        } else {
                                            $User = $owner.User
                                        }
                                    }
                                }
                            } catch {}
                        }

                        if ([string]::IsNullOrWhiteSpace($User)) {
                            try {
                                # FIX: WinRM IP TrustedHost hatasına takılmamak için C:\Users taramasını WMI/CIM (Win32_UserProfile) üzerinden yapıyoruz.
                                $LastProfile = Get-CimInstance -ComputerName $IP -ClassName Win32_UserProfile -Filter "Special=$false" -OperationTimeoutSec 3 -ErrorAction SilentlyContinue | Sort-Object LastUseTime -Descending | Select-Object -First 1
                                if ($LastProfile -and $LastProfile.LocalPath) { 
                                    $LastUserDir = ($LastProfile.LocalPath -split '\\')[-1]
                                    $PCInfo.Username = "Last: $LastUserDir" 
                                } else { 
                                    $PCInfo.Username = $L.SessionClosed 
                                }
                            } catch { $PCInfo.Username = $L.SessionClosed }
                        } else {
                            $PCInfo.Username = $User
                        }
                    } catch { $PCInfo.Username = $L.Unreachable }

                } else {
                    # WinRM Kapalı: Switch, Router, Firewall, PDU Akıllı İsimlendirme
                    if ($PCInfo.Manufacturer -ne "-" -and -not [string]::IsNullOrWhiteSpace($PCInfo.Manufacturer)) {
                        if ($PCInfo.ComputerName -eq $L.Querying -or $PCInfo.ComputerName -eq "DNS Record Missing" -or $PCInfo.ComputerName -eq $L.PrinterOther -or $PCInfo.ComputerName -eq $L.NetworkDevice) {
                            $PCInfo.ComputerName = $PCInfo.Manufacturer
                        }
                    } elseif ($PCInfo.ComputerName -eq $L.Querying -or $PCInfo.ComputerName -eq "DNS Record Missing") {
                        # WinRM yoksa, MAC adresi okunmamışsa ve net bir isim bulunamamışsa tahmin yapma!
                        $PCInfo.ComputerName = $L.UnknownDevice
                    }

                    if (-not $ChkProtLLDP.IsChecked) {
                        $PCInfo.SwitchName = $L.LLDPUnselected
                        $PCInfo.Port       = $L.LLDPUnselected
                        $PCInfo.VLAN       = $L.LLDPUnselected
                    }
                }

            } else {
                $PCInfo = [PSCustomObject]@{
                    ClientIP     = $IP
                    Ping         = $L.PingClosed
                    WinRM        = $L.WinRMClosed
                    ComputerName = $L.OfflineNode
                    Username     = "-"
                    OS           = "-"
                    CPU          = "-"
                    RAM          = "-"
                    GPU          = "-"
                    DiskInfo     = "-"
                    PC_MAC       = "-"
                    OpenPorts    = "-"
                    Manufacturer = "-"
                    SwitchName   = if ($ChkProtLLDP.IsChecked) { "-" } else { $L.LLDPUnselected }
                    Port         = if ($ChkProtLLDP.IsChecked) { "-" } else { $L.LLDPUnselected }
                    VLAN         = if ($ChkProtLLDP.IsChecked) { "-" } else { $L.LLDPUnselected }
                    Uptime       = "-"
                    TimeStamp    = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
                    DeviceID     = "-"
                    ProductID    = "-"
                    OSVersion    = "-"
                    OSBuild      = "-"
                    InstallDate  = "-"
                    SystemType   = "-"
                    IsOnline     = $false
                }

                $MasterList.Add($PCInfo)
            }

            # Her IP taranmasında EKRAN ve SAYAÇLARI CANLI GÜNCELLE
            Refresh-GridAndReport
        }

        Refresh-GridAndReport

        $L = Get-CurrentLang
        
        # Tarama Bittiğinde İlerleme Barını YEŞİL Yap ve Finished İbaresini Göster
        $ProgBar.Value = 100
        $ProgBar.Foreground = [System.Windows.Media.Brushes]::ForestGreen
        
        $TxtFinished.Text = $L.Finished
        $TxtFinished.Visibility = "Visible"
        
        $TxtStatus.Text = $L.StatusDone -f $ObservableCollection.Count
        $TxtStatus.Foreground = [System.Windows.Media.Brushes]::ForestGreen
        
        $BtnBaslat.IsEnabled = $true
		$BtnDur.IsEnabled = $false
        $BtnMyNetwork.IsEnabled = $true
        $ChkKapali.IsEnabled = $true
        $BtnProtocols.IsEnabled = $true
		$MenuLangEN.IsEnabled = $true
		$MenuLangTR.IsEnabled = $true
        if (Test-Path -Path $ReportPath) { $BtnRaporAc.IsEnabled = $true }
    })
}

# Export CSV Butonu
if ($BtnRaporAc) {
    $BtnRaporAc.Add_Click({
        $L = Get-CurrentLang
        $sfd = New-Object Microsoft.Win32.SaveFileDialog
        $sfd.Filter = "CSV Files (*.csv)|*.csv|All Files (*.*)|*.*"
        $sfd.FileName = "LokiPing_Report_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
        if ($sfd.ShowDialog() -eq $true) {
            $filterText = if ($TxtSearch) { $TxtSearch.Text.Trim().ToLower() } else { "" }
            $FilteredList = $MasterList | Where-Object { 
                ($_.IsOnline -or $ChkKapali.IsChecked) -and
                ([string]::IsNullOrWhiteSpace($filterText) -or 
                 ($_.ClientIP -and $_.ClientIP.ToLower().Contains($filterText)) -or 
                 ($_.ComputerName -and $_.ComputerName.ToLower().Contains($filterText)) -or 
                 ($_.Username -and $_.Username.ToLower().Contains($filterText)) -or 
                 ($_.OS -and $_.OS.ToLower().Contains($filterText)) -or 
                 ($_.CPU -and $_.CPU.ToLower().Contains($filterText)) -or 
                 ($_.Manufacturer -and $_.Manufacturer.ToLower().Contains($filterText)) -or 
                 ($_.SwitchName -and $_.SwitchName.ToLower().Contains($filterText)) -or 
                 ($_.OpenPorts -and $_.OpenPorts.ToLower().Contains($filterText)))
            }
            $FilteredList | Select-Object ClientIP, Ping, WinRM, ComputerName, Username, OS, CPU, RAM, GPU, DiskInfo, PC_MAC, OpenPorts, Manufacturer, SwitchName, Port, VLAN, Uptime, TimeStamp, DeviceID, ProductID, OSVersion, OSBuild, InstallDate | 
                Export-Csv -Path $sfd.FileName -NoTypeInformation -Encoding UTF8 -Force
            Invoke-Item $sfd.FileName
        }
    })
}

# Varsayılan Dili Başlat ve Uygulamayı Aç
Set-Language
$window.ShowDialog() | Out-Null