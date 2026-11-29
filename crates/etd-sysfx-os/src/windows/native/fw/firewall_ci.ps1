        # Disposable CI runners only (the `ci-test-fixtures` feature): what the
        # shell runs with, and a request that takes its time.
        'diagnostics' {
            Import-Module -Name ([IO.Path]::Combine($PSHOME,'Modules','Microsoft.PowerShell.Security','Microsoft.PowerShell.Security.psd1'))
            $imported = $null
            if ($q.module) { try { Import-Module -Name $q.module; $imported = 'imported' } catch { $imported = [string]$_.Exception.Message } }
            $vars = [Environment]::GetEnvironmentVariables()
            $self = [Diagnostics.Process]::GetCurrentProcess()
            return @{
                pid=$PID
                image=[string]$self.MainModule.FileName
                version=[string]$PSVersionTable.PSVersion
                edition=[string]$PSVersionTable.PSEdition
                policy=[string](Get-ExecutionPolicy)
                policies=@(Get-ExecutionPolicy -List | ForEach-Object { "$($_.Scope)=$($_.ExecutionPolicy)" })
                language=[string]$ExecutionContext.SessionState.LanguageMode
                autoload=[string]$PSModuleAutoLoadingPreference
                module=$imported
                documents=[Environment]::GetFolderPath('MyDocuments')
                appdata=[Environment]::GetFolderPath('ApplicationData')
                local=[Environment]::GetFolderPath('LocalApplicationData')
                environment=@($vars.Keys | Sort-Object | ForEach-Object { "$_=$($vars[$_])" })
                modules=@(Get-Module | ForEach-Object { "$($_.Name)=$($_.Path)" })
                images=@($self.Modules | ForEach-Object { [string]$_.FileName })
            }
        }
        'hold' { [Threading.Thread]::Sleep(1000 * [int]$q.seconds); return 'held' }
