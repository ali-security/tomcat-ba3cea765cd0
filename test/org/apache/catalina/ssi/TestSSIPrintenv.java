/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.ssi;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;

/*
 * The output of the SSI printenv command includes values that are under the
 * control of the client (e.g. request headers) so it must be encoded to
 * prevent cross-site scripting (CVE-2019-0221).
 */
public class TestSSIPrintenv extends TomcatBaseTest {

    private static final String XSS = "<script>alert('xss')</script>";
    private static final String XSS_ENCODED =
            "&lt;script&gt;alert(&#39;xss&#39;)&lt;&#47;script&gt;";


    @Test
    public void testVariableValueIsEncoded() throws Exception {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        resolver.setVariableValue("testVariable", XSS);
        SSIMediator mediator = new SSIMediator(resolver, 0);

        StringWriter output = new StringWriter();
        PrintWriter writer = new PrintWriter(output);
        new SSIPrintenv().process(mediator, "printenv", new String[0], new String[0], writer);
        writer.flush();

        String text = output.toString();
        Assert.assertFalse(text, text.contains(XSS));
        Assert.assertTrue(text, text.contains("testVariable=" + XSS_ENCODED + "\n"));
    }


    @Test
    public void testRequestHeaderIsEncoded() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        File appDir = new File(getTemporaryDirectory(), "ssi-printenv");
        Assert.assertTrue(appDir.mkdirs());
        addDeleteOnTearDown(appDir);
        Files.write(new File(appDir, "printenv.shtml").toPath(),
                "<pre><!--#printenv --></pre>".getBytes(StandardCharsets.ISO_8859_1));

        Context ctx = tomcat.addContext("/test", appDir.getAbsolutePath());
        // SSI requires a privileged Context
        ctx.setPrivileged(true);

        Tomcat.addServlet(ctx, "default", "org.apache.catalina.servlets.DefaultServlet");
        ctx.addServletMappingDecoded("/", "default");

        FilterDef ssiFilter = new FilterDef();
        ssiFilter.setFilterName("ssiFilter");
        ssiFilter.setFilterClass(SSIFilter.class.getName());
        FilterMap ssiFilterMap = new FilterMap();
        ssiFilterMap.setFilterName("ssiFilter");
        ssiFilterMap.addURLPatternDecoded("*.shtml");
        ctx.addFilterDef(ssiFilter);
        ctx.addFilterMap(ssiFilterMap);

        ctx.addMimeMapping("shtml", "text/x-server-parsed-html");

        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        List<String> userAgent = new ArrayList<>();
        userAgent.add(XSS);
        reqHead.put("User-Agent", userAgent);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/test/printenv.shtml", body,
                reqHead, null);

        Assert.assertEquals(200, rc);

        String text = body.toString();
        Assert.assertFalse(text, text.contains(XSS));
        Assert.assertTrue(text, text.contains("HTTP_USER_AGENT=" + XSS_ENCODED));
    }


    private static class TesterSSIExternalResolver implements SSIExternalResolver {

        private final Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            variableNames.addAll(variables.keySet());
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            if (value == null) {
                variables.remove(name);
            } else {
                variables.put(name, value);
            }
        }

        @Override
        public Date getCurrentDate() {
            return new Date();
        }

        @Override
        public long getFileSize(String path, boolean virtual) throws IOException {
            return 0;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual) throws IOException {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual) throws IOException {
            return "";
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}
