package xyz.zivoralabs.toolip;
import com.google.gson.JsonParser;
import com.intellij.ide.impl.TrustedProjects;
import com.intellij.ide.util.PropertiesComponent;
import com.intellij.openapi.actionSystem.*;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.progress.*;
import com.intellij.openapi.ui.Messages;
import java.nio.file.*;
import java.util.*;
import org.jetbrains.annotations.NotNull;

/** Verify external signed evidence against operator-supplied subject pins using Toolip itself. */
public final class VerifyPolicyAction extends AnAction {
    @Override public void actionPerformed(@NotNull AnActionEvent event){
        var project=event.getProject();
        if(project==null||project.getBasePath()==null||!TrustedProjects.isTrusted(project))return;
        String[] labels={"Absolute report file","Absolute operator-owned trust-store file outside project","Trusted signer key ID","Expected full commit SHA","Expected policy SHA-256","Expected scanner artifact SHA-256","Expected source tree SHA-256"};
        String[] values=new String[labels.length];
        for(int i=0;i<labels.length;i++){values[i]=Messages.showInputDialog(project,labels[i],"Verify Toolip Evidence",null);if(values[i]==null)return;}
        if(!values[2].matches("[A-Za-z0-9_.:-]{1,128}")||!values[3].matches("(?:[a-f0-9]{40}|[a-f0-9]{64})")||!values[4].matches("[a-f0-9]{64}")||!values[5].matches("[a-f0-9]{64}")||!values[6].matches("[a-f0-9]{64}")){Messages.showErrorDialog(project,"Invalid expected evidence identity.","Toolip");return;}
        var settings=PropertiesComponent.getInstance();String node=settings.getValue("toolip.node"),cli=settings.getValue("toolip.cli");
        if(node==null||cli==null)return;
        new Task.Backgroundable(project,"Verify Toolip Policy Evidence",true){
            @Override public void run(@NotNull ProgressIndicator indicator){
                String message;
                try{
                    Path root=Path.of(project.getBasePath()).toRealPath(),n=Path.of(node),c=Path.of(cli),report=Path.of(values[0]),trust=Path.of(values[1]);
                    if(!n.isAbsolute()||!c.isAbsolute()||!report.isAbsolute()||!trust.isAbsolute())throw new IllegalArgumentException();
                    n=n.toRealPath();c=c.toRealPath();trust=trust.toRealPath();
                    if(n.startsWith(root)||c.startsWith(root)||trust.startsWith(root)||!Files.isExecutable(n)||!Files.isRegularFile(c)||!Files.isRegularFile(trust))throw new IllegalArgumentException();
                    String output=ReviewContextAction.execute(n,c,List.of("report","badge",report.toString(),"--trust-store",trust.toString(),"--key-id",values[2],"--commit",values[3],"--policy-sha256",values[4],"--scanner-artifact-sha256",values[5],"--source-tree-sha256",values[6],"--project-root",root.toString(),"--format","json"),indicator);
                    String state=JsonParser.parseString(output).getAsJsonObject().get("state").getAsString();
                    if(!Set.of("policy-passing","findings","incomplete","failed","stale","unverified").contains(state))state="unverified";
                    message="Signed evidence state: "+state+". This applies only to the independently specified commit, scanner, policy and source tree; not to the unsaved editor buffer.";
                }catch(Exception e){message="Policy evidence unverified. No pass established.";}
                String result=message;
                ApplicationManager.getApplication().invokeLater(()->{if(!project.isDisposed()&&TrustedProjects.isTrusted(project))Messages.showInfoMessage(project,result,"Toolip Policy Evidence");});
            }
        }.queue();
    }
}
