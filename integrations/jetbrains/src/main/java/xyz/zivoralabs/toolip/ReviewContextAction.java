package xyz.zivoralabs.toolip;

import com.google.gson.JsonParser;
import com.intellij.ide.impl.TrustedProjects;
import com.intellij.ide.util.PropertiesComponent;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.progress.ProgressIndicator;
import com.intellij.openapi.progress.Task;
import com.intellij.openapi.ui.Messages;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import org.jetbrains.annotations.NotNull;

/** Explicit, read-only context inspection; no repository fetch, policy mutation or external requests. */
public final class ReviewContextAction extends AnAction {
    @Override public void actionPerformed(@NotNull AnActionEvent event) {
        var project=event.getProject();
        if(project==null || project.getBasePath()==null || !TrustedProjects.isTrusted(project))return;
        String base=Messages.showInputDialog(project,"Exact local base commit SHA (40 or 64 hex characters)","Toolip PR Base",null);
        if(base==null)return;
        String head=Messages.showInputDialog(project,"Exact local head commit SHA (40 or 64 hex characters)","Toolip PR Head",null);
        if(head==null)return;
        if(!base.matches("(?:[a-f0-9]{40}|[a-f0-9]{64})")||!head.matches("(?:[a-f0-9]{40}|[a-f0-9]{64})")){
            Messages.showErrorDialog(project,"Use exact immutable commit SHAs.","Toolip");return;
        }
        var settings=PropertiesComponent.getInstance();
        String node=settings.getValue("toolip.node"),cli=settings.getValue("toolip.cli");
        if(node==null||cli==null){Messages.showErrorDialog(project,"Configure the trusted local analyzer first.","Toolip");return;}
        new Task.Backgroundable(project,"Toolip PR Context",true){
            @Override public void run(@NotNull ProgressIndicator indicator){
                String message;
                try{
                    Path root=Path.of(project.getBasePath()).toRealPath();
                    Path n=Path.of(node),c=Path.of(cli);
                    if(!n.isAbsolute()||!c.isAbsolute())throw new IOException("Trusted paths required");
                    n=n.toRealPath();c=c.toRealPath();
                    if(n.startsWith(root)||c.startsWith(root)||!Files.isExecutable(n)||!Files.isRegularFile(c))throw new IOException("Invalid analyzer paths");
                    var r=execute(n,c,List.of("pr-scan",base,head,"--path",root.toString(),"--json"),indicator);
                    var obj=JsonParser.parseString(r).getAsJsonObject();
                    if(!base.equals(obj.get("baseCommit").getAsString())||!head.equals(obj.get("headCommit").getAsString()))throw new IOException("Revision mismatch");
                    message="Diff-only analysis: "+(obj.get("analysisState").getAsString().equals("failed")?"failed":"partial")+
                        ". Introduced findings: "+obj.getAsJsonArray("introduced").size()+". Fixed observations: "+obj.getAsJsonArray("fixed").size()+
                        ". Whole-project policy is not evaluated. No repository modifications or PR comments were made.";
                }catch(Exception error){message="PR context unavailable or incomplete. No policy pass was established.";}
                String result=message;
                ApplicationManager.getApplication().invokeLater(()->{if(!project.isDisposed()&&TrustedProjects.isTrusted(project))Messages.showInfoMessage(project,result,"Toolip PR Context");});
            }
        }.queue();
    }
    static String execute(Path node,Path cli,List<String> args,ProgressIndicator indicator) throws Exception{
        List<String> command=new ArrayList<>();command.add(node.toString());command.add(cli.toString());command.addAll(args);
        var builder=new ProcessBuilder(command);builder.directory(cli.getParent().toFile());
        var env=builder.environment();String systemRoot=env.get("SystemRoot");env.clear();
        if(systemRoot!=null){env.put("SystemRoot",systemRoot);env.put("PATH",systemRoot+"\\System32;C:\\Program Files\\Git\\cmd");}
        else env.put("PATH","/usr/bin:/bin:/usr/local/bin");
        env.put("GIT_CONFIG_NOSYSTEM","1");env.put("GIT_CONFIG_GLOBAL",systemRoot==null?"/dev/null":"NUL");
        var process=builder.start();
        var pool=Executors.newFixedThreadPool(2);
        try{
            process.getOutputStream().close();
            var out=pool.submit(()->process.getInputStream().readNBytes(4*1024*1024+1));
            var err=pool.submit(()->process.getErrorStream().readNBytes(65537));
            long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(60);
            while(!process.waitFor(100,TimeUnit.MILLISECONDS)){
                indicator.checkCanceled();
                if(System.nanoTime()>deadline)throw new TimeoutException("Toolip context timed out");
            }
            byte[] bytes=out.get(2,TimeUnit.SECONDS);
            if(bytes.length>4*1024*1024||err.get(2,TimeUnit.SECONDS).length>65536)throw new IOException("Bounded output exceeded");
            return new String(bytes,StandardCharsets.UTF_8);
        }finally{if(process.isAlive())process.destroyForcibly();pool.shutdownNow();}
    }
}
