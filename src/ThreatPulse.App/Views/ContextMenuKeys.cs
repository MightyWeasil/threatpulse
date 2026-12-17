using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;

namespace ThreatPulse.App.Views;

/// <summary>Opens the context menu of the focused card on Menu key or Shift+F10.</summary>
internal static class ContextMenuKeys
{
    public static void Handle(KeyEventArgs e)
    {
        if (!(e.Key == Key.Apps || (e.Key == Key.F10 && e.KeyModifiers.HasFlag(KeyModifiers.Shift)))) return;
        if (e.Source is not Visual v) return;
        var owner = v.GetSelfAndVisualAncestors().OfType<Control>().FirstOrDefault(c => c.ContextMenu is not null);
        if (owner?.ContextMenu is null) return;
        owner.ContextMenu.Open(owner);
        e.Handled = true;
    }
}
