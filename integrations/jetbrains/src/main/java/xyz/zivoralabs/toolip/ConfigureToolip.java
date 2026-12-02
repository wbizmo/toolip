package xyz.zivoralabs.toolip;

import com.intellij.ide.util.PropertiesComponent;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.ui.Messages;
import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer;
import org.jetbrains.annotations.NotNull;

public final class ConfigureToolip extends AnAction {
    @Override public void actionPerformed(@NotNull AnActionEvent event) {
        var project = event.getProject();
        if (project == null || !com.intellij.ide.impl.TrustedProjects.isTrusted(project)) return;
        var settings = PropertiesComponent.getInstance();
        String node = Messages.showInputDialog(project, "Absolute path to a trusted, patched Node executable outside your project", "Toolip Node", null, settings.getValue("toolip.node", ""), null);
        if (node == null) return;
        String cli = Messages.showInputDialog(project, "Absolute path to the verified Toolip dist/src/index.js outside your project", "Toolip CLI", null, settings.getValue("toolip.cli", ""), null);
        if (cli == null) return;
        String filters = Messages.showInputDialog(project, "Optional comma-separated rule IDs to hide in this IDE only (does not modify policy or scanner results)", "Toolip Display Filters", null, settings.getValue("toolip.hiddenRules", ""), null);
        if (filters == null) return;
        if (!filters.matches("(?:[A-Za-z0-9_.:-]{1,128}(?:,[A-Za-z0-9_.:-]{1,128}){0,99})?")) { Messages.showErrorDialog(project, "Invalid display filter list.", "Toolip"); return; }
        settings.setValue("toolip.hiddenRules", filters);
        settings.setValue("toolip.node", node);
        settings.setValue("toolip.cli", cli);
        DaemonCodeAnalyzer.getInstance(project).restart();
    }
}
