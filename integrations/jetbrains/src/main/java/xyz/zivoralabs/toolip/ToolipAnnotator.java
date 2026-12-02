package xyz.zivoralabs.toolip;

import com.google.gson.*;
import com.intellij.ide.impl.TrustedProjects;
import com.intellij.ide.util.PropertiesComponent;
import com.intellij.lang.annotation.*;
import com.intellij.openapi.editor.Document;
import com.intellij.openapi.fileEditor.FileDocumentManager;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.util.TextRange;
import com.intellij.psi.PsiFile;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.concurrent.*;
import org.jetbrains.annotations.NotNull;

public final class ToolipAnnotator extends ExternalAnnotator<ToolipAnnotator.Input, ToolipAnnotator.Output> {
    private static final Semaphore SLOTS = new Semaphore(2);
    private static final int INPUT_LIMIT = 262144, OUTPUT_LIMIT = 1048576;
    record Input(Document document, long revision, String text, String relative, Path root, Path node, Path cli) {}
    record Output(Input input, JsonObject response) {}
    @Override public Input collectInformation(@NotNull PsiFile file) {
        var project = file.getProject();
        if (!TrustedProjects.isTrusted(project) || project.getBasePath() == null || file.getVirtualFile() == null) return null;
        Document doc = FileDocumentManager.getInstance().getDocument(file.getVirtualFile());
        if (doc == null || doc.getTextLength() > INPUT_LIMIT) return null;
        try {
            var settings = PropertiesComponent.getInstance(); // application scope, never project settings
            String ns = settings.getValue("toolip.node"), cs = settings.getValue("toolip.cli");
            if (ns == null || cs == null) return null;
            Path root = Path.of(project.getBasePath()).toRealPath();
            Path source = Path.of(file.getVirtualFile().getPath()).toRealPath();
            Path n = Path.of(ns), c = Path.of(cs);
            if (!source.startsWith(root) || !n.isAbsolute() || !c.isAbsolute()) return null;
            n = n.toRealPath(); c = c.toRealPath();
            if (n.startsWith(root) || c.startsWith(root) || !Files.isRegularFile(n) || !Files.isExecutable(n) || !Files.isRegularFile(c)) return null;
            String relative = root.relativize(source).toString().replace(File.separatorChar, '/');
            String text = doc.getText();
            if (text.getBytes(StandardCharsets.UTF_8).length > INPUT_LIMIT) return null;
            return new Input(doc,doc.getModificationStamp(),text,relative,root,n,c);
        } catch (IOException | InvalidPathException ignored) { return null; }
    }
    @Override public Output doAnnotate(Input input) {
        if (input == null || !SLOTS.tryAcquire()) return null;
        Process process = null;
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            ProgressManager.checkCanceled();
            if (input.document().getModificationStamp() != input.revision()) return null;
            ProcessBuilder builder = new ProcessBuilder(input.node().toString(),input.cli().toString(),"editor-diagnostics");
            builder.directory(input.cli().getParent().toFile());
            var env = builder.environment();
            String systemRoot=env.get("SystemRoot"), windir=env.get("WINDIR");
            env.clear(); if(systemRoot!=null)env.put("SystemRoot",systemRoot); if(windir!=null)env.put("WINDIR",windir);
            process=builder.start();
            final Process worker=process;
            Future<byte[]> stdout=pool.submit(()->worker.getInputStream().readNBytes(OUTPUT_LIMIT+1));
            Future<byte[]> stderr=pool.submit(()->worker.getErrorStream().readNBytes(65537));
            JsonObject request=new JsonObject(), params=new JsonObject();
            request.addProperty("jsonrpc","2.0");request.addProperty("id",1);request.addProperty("method","toolip/diagnostics");
            params.addProperty("protocolVersion",1);params.addProperty("document",input.relative());params.addProperty("revision",1);params.addProperty("text",input.text());request.add("params",params);
            Future<?> stdin=pool.submit(()->{try(var stream=worker.getOutputStream()){stream.write(request.toString().getBytes(StandardCharsets.UTF_8));}return null;});
            long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(8);
            while(!worker.waitFor(50,TimeUnit.MILLISECONDS)){
                ProgressManager.checkCanceled();
                if(System.nanoTime()>=deadline || input.document().getModificationStamp()!=input.revision())return null;
            }
            if(worker.exitValue()!=0)return null;
            stdin.get(1,TimeUnit.SECONDS);
            byte[] bytes=stdout.get(1,TimeUnit.SECONDS);
            if(bytes.length>OUTPUT_LIMIT || stderr.get(1,TimeUnit.SECONDS).length>65536)return null;
            var response=JsonParser.parseString(new String(bytes,StandardCharsets.UTF_8)).getAsJsonObject();
            if(response.get("id").getAsInt()!=1||!response.has("result"))return null;
            var result=response.getAsJsonObject("result");
            if(result.get("protocolVersion").getAsInt()!=1||result.get("revision").getAsInt()!=1||!"document".equals(result.get("scope").getAsString())||!"not-evaluated".equals(result.get("projectState").getAsString()))return null;
            return new Output(input,result);
        } catch (IOException | ExecutionException | TimeoutException | JsonParseException | IllegalStateException e) { return null; }
        catch(InterruptedException e){Thread.currentThread().interrupt();return null;}
        finally{if(process!=null&&process.isAlive())process.destroyForcibly();pool.shutdownNow();SLOTS.release();}
    }
    @Override public void apply(@NotNull PsiFile file,Output output,@NotNull AnnotationHolder holder){
        if(output==null||!TrustedProjects.isTrusted(file.getProject())||output.input().document().getModificationStamp()!=output.input().revision())return;
        Document doc=output.input().document();
        try{
            var findings=output.response().getAsJsonArray("diagnostics");
            if(output.response().get("truncated").getAsBoolean()&&doc.getTextLength()>0) holder.newAnnotation(HighlightSeverity.INFORMATION,"Toolip document diagnostics truncated; project policy not evaluated.").range(new TextRange(0,1)).create();
            if(findings.size()>500)return;
            for(JsonElement element:findings){
                var f=element.getAsJsonObject();String rule=f.get("ruleId").getAsString(),severity=f.get("severity").getAsString();
                if(!rule.matches("[A-Za-z0-9_.:-]{1,128}"))continue;
                if(java.util.Arrays.asList(PropertiesComponent.getInstance().getValue("toolip.hiddenRules","").split(",")).contains(rule))continue;
                int line=f.get("line").getAsInt()-1,column=f.get("column").getAsInt()-1;
                if(line<0||line>=doc.getLineCount()||column<0)continue;
                int start=doc.getLineStartOffset(line)+column,end=doc.getLineEndOffset(line);
                if(start>=end)continue;
                var level=switch(severity){case "critical","high"->HighlightSeverity.ERROR;case "medium"->HighlightSeverity.WARNING;default->HighlightSeverity.WEAK_WARNING;};
                holder.newAnnotation(level,"Toolip "+rule+" (document only; project policy not evaluated)").range(new TextRange(start,Math.min(start+1,end))).create();
            }
        }catch(RuntimeException ignored){/* malformed evidence is never reported as clean */}
    }
}
