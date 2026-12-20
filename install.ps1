# Installs aruba-sign on Windows from a GitHub release, after checking its
# SHA-256 and its provenance attestation (built by this repository's release
# workflow).
#
#   irm https://raw.githubusercontent.com/zupolgec/aruba-sign/main/install.ps1 | iex
#
# Settings: $env:ARUBA_SIGN_VERSION (X.Y.Z, default the latest),
# $env:ARUBA_SIGN_INSTALL_DIR (default %LOCALAPPDATA%\aruba-sign\bin).
# Verifying the attestation needs GitHub CLI (gh), without login.

function Install-ArubaSign {
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	$repo = 'zupolgec/aruba-sign'
	$base = if ($env:ARUBA_SIGN_DOWNLOAD_BASE) { $env:ARUBA_SIGN_DOWNLOAD_BASE.TrimEnd('/') } else { "https://github.com/$repo" }
	# Plain http only for a test release server on this machine: the parsed
	# host must be loopback, so http://127.0.0.1:80@other.host is refused.
	$u = $null
	if (-not [Uri]::TryCreate($base, 'Absolute', [ref]$u) -or $u.UserInfo -or -not ($u.Scheme -eq 'https' -or ($u.Scheme -eq 'http' -and @('127.0.0.1', 'localhost', '[::1]') -contains $u.Host))) {
		throw 'ARUBA_SIGN_DOWNLOAD_BASE deve essere https'
	}
	$dest = if ($env:ARUBA_SIGN_INSTALL_DIR) { $env:ARUBA_SIGN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'aruba-sign\bin' }

	if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
		throw 'serve GitHub CLI (gh) per verificare la provenienza della release: https://cli.github.com (non serve fare login)'
	}
	$arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { throw "architettura non supportata: $env:PROCESSOR_ARCHITECTURE" } }

	if ($env:ARUBA_SIGN_VERSION) {
		$tag = 'v' + $env:ARUBA_SIGN_VERSION.TrimStart('v')
	} else {
		$request = [System.Net.HttpWebRequest]::Create("$base/releases/latest")
		$request.Method = 'HEAD'
		$request.AllowAutoRedirect = $false
		$response = $request.GetResponse()
		$location = $response.Headers['Location']
		$response.Close()
		$tag = ($location -split '/releases/tag/')[-1]
	}
	if ($tag -notmatch '^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') { throw "ultima versione non trovata (controllare la connessione o $base/releases)" }

	$name = "aruba-sign_windows_$arch"
	$work = Join-Path ([System.IO.Path]::GetTempPath()) ("aruba-sign-" + [System.Guid]::NewGuid())
	New-Item -ItemType Directory -Path $work | Out-Null
	try {
		$zip = Join-Path $work "$name.zip"
		$sums = Join-Path $work 'checksums.txt'
		$bundle = Join-Path $work 'attestations.intoto.jsonl'
		# Same limits as aruba-sign upgrade, checked before anything reads the files.
		foreach ($f in @(@($zip, 200MB), @($sums, 1MB), @($bundle, 10MB))) {
			$leaf = Split-Path -Leaf $f[0]
			Invoke-WebRequest -UseBasicParsing "$base/releases/download/$tag/$leaf" -OutFile $f[0]
			if ((Get-Item $f[0]).Length -gt $f[1]) { throw "$leaf troppo grande: niente installato" }
		}

		$want = (Get-Content $sums | Where-Object { ($_ -split '\s+')[1] -eq "$name.zip" } | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
		$got = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
		if (-not $want -or $want.ToLower() -ne $got) { throw "SHA-256 dell'archivio non corrispondente: niente installato" }
		& gh attestation verify $zip --bundle $bundle --repo $repo --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" --deny-self-hosted-runners *> $null
		if ($LASTEXITCODE -ne 0) { throw 'provenienza della release non verificata: niente installato' }

		Expand-Archive -Path $zip -DestinationPath $work
		New-Item -ItemType Directory -Force -Path $dest | Out-Null
		$target = Join-Path $dest 'aruba-sign.exe'
		# The same lock as aruba-sign upgrade: one install or upgrade at a time.
		$lockPath = Join-Path $dest '.aruba-sign-upgrade.lock'
		try { $lock = [System.IO.File]::Open($lockPath, 'CreateNew', 'Write') } catch {
			throw "un altro aggiornamento è in corso in $dest (se non è vero, eliminare $lockPath)"
		}
		$lock.Close()
		# Names for this install only: a concurrent run never touches them.
		$id = [System.Guid]::NewGuid().ToString('N')
		$new = Join-Path $dest ".aruba-sign-new-$id.exe"
		$old = Join-Path $dest ".aruba-sign-old-$id.exe"
		try {
			Copy-Item (Join-Path $work "$name\aruba-sign.exe") $new -Force
			$v = (& $new version --json | ConvertFrom-Json).version
			if ($LASTEXITCODE -ne 0 -or $v -ne $tag.TrimStart('v')) { throw "il binario scaricato risponde $v invece di $($tag.TrimStart('v')): niente installato" }
			# A running exe cannot be replaced: move it aside, put it back on failure.
			$moved = $false
			if (Test-Path $target) { Move-Item $target $old; $moved = $true }
			try {
				Move-Item $new $target
			} catch {
				if ($moved) {
					# The only copy of the previous version keeps its old- name,
					# which no cleanup ever deletes.
					try { Move-Item $old $target } catch { throw "installazione fallita e versione precedente non ripristinata: si trova in $old, rinominarla in $target" }
				}
				throw
			}
			if ($moved) {
				# Replaced for good: delete it, or leave it to aruba-sign as trash- if it is in use.
				try { Remove-Item $old -Force -ErrorAction Stop } catch {
					Rename-Item $old (Split-Path -Leaf ($old -replace '\.aruba-sign-old-', '.aruba-sign-trash-')) -ErrorAction SilentlyContinue
				}
			}
		} finally {
			Remove-Item $new -Force -ErrorAction SilentlyContinue
			Remove-Item $lockPath -Force -ErrorAction SilentlyContinue
		}
		$installed = "aruba-sign $v"

		$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
		if (($userPath -split ';') -notcontains $dest) {
			[Environment]::SetEnvironmentVariable('Path', "$dest;$userPath", 'User')
			Write-Host "$dest aggiunta al PATH dell'utente: aprire un nuovo terminale"
		}
		Write-Host "$installed installato in $target"
		Write-Host 'Per iniziare: aruba-sign profile add NOME --store 1password|keychain|none; per gli agenti: aruba-sign skill'
	} finally {
		Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
	}
}

Install-ArubaSign
