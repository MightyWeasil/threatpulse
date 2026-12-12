using CommunityToolkit.Mvvm.ComponentModel;

namespace ThreatPulse.App.ViewModels;

public abstract class ViewModelBase : ObservableObject
{
    /// <summary>Called each time the page is shown.</summary>
    public virtual Task ActivateAsync() => Task.CompletedTask;
}
