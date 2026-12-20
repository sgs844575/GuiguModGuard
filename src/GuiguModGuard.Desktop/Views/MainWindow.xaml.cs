using System.ComponentModel;
using System.Windows;
using GuiguModGuard.Desktop.ViewModels;

namespace GuiguModGuard.Desktop.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (DataContext is MainViewModel viewModel)
        {
            viewModel.Shutdown();
        }

        base.OnClosing(e);
    }
}
