using Avalonia.Controls;
using Avalonia.Controls.Templates;
using ThreatPulse.App.ViewModels;

namespace ThreatPulse.App;

/// <summary>ViewModel-first: FooViewModel -> FooView (same assembly, Views namespace).</summary>
public sealed class ViewLocator : IDataTemplate
{
    public bool Match(object? data) => data is ViewModelBase;

    public Control? Build(object? data)
    {
        if (data is null) return null;
        var name = data.GetType().FullName!.Replace("ViewModels", "Views").Replace("ViewModel", "View");
        var type = Type.GetType(name);
        return type is not null && Activator.CreateInstance(type) is Control c
            ? c
            : new TextBlock { Text = "View not found: " + name };
    }
}
