using System.Windows;
using GuiguModGuard.Desktop.Services;
using GuiguModGuard.Desktop.Views;

namespace GuiguModGuard.Desktop;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        if (e.Args.Any(argument => argument.Equals("--headless-scan", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                var exitCode = await HeadlessRunner.RunAsync(e.Args).ConfigureAwait(true);
                Shutdown(exitCode);
            }
            catch
            {
                Shutdown(2);
            }

            return;
        }

        base.OnStartup(e);
        var mainWindow = new MainWindow();
        mainWindow.Show();
    }
}
