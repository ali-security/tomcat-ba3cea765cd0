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
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * When enableCmdLineArguments is true, the query string is used to generate
 * the command line arguments passed to the CGI script. When the script is run
 * on Windows, Java passes those arguments to the OS in a way that allows
 * characters such as '&' to inject additional commands (CVE-2019-0232). The
 * arguments must therefore match the cmdLineArgumentsEncoded and
 * cmdLineArgumentsDecoded patterns else the request is rejected.
 *
 * The Windows default for cmdLineArgumentsDecoded is configured explicitly so
 * these tests behave the same way on every platform.
 */
public class TestCGIServletCmdLineArguments extends TomcatBaseTest {

    private static final String SCRIPT_FILE = "args.sh";
    private static final String CGI_PATH_PREFIX = "WEB-INF/cgi";
    private static final String CGI_MARKER = "CGI-EXECUTED";
    private static final String WINDOWS_DECODED_PATTERN = "[a-zA-Z0-9\\Q-_.\\/:\\E]+";

    private static final String SCRIPT =
            "#!/bin/sh" + "\n" +
            "echo \"Content-Type: text/plain\"" + "\n" +
            "echo \"\"" + "\n" +
            "echo \"" + CGI_MARKER + "\"" + "\n" +
            "echo \"ARGS=[$*]\"" + "\n";

    private File tempDocBase;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi").toFile();
        File cgiDir = new File(tempDocBase, CGI_PATH_PREFIX);
        Assert.assertTrue(cgiDir.mkdirs());
        File script = new File(cgiDir, SCRIPT_FILE);
        Files.write(script.toPath(), SCRIPT.getBytes(StandardCharsets.ISO_8859_1));
        Assert.assertTrue(script.isFile());
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    @Test
    public void testValidArgumentsArePassed() throws Exception {
        startCgiServlet(WINDOWS_DECODED_PATTERN, null);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+second", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGS=[first second]"));
    }


    /*
     * The decoded argument "&dir" is the classic Windows command injection.
     * It is a valid encoded argument so it must be rejected by the decoded
     * pattern and the script must not be executed.
     */
    @Test
    public void testCommandInjectionArgumentIsRejected() throws Exception {
        startCgiServlet(WINDOWS_DECODED_PATTERN, null);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+%26dir", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 404, rc);
        Assert.assertFalse(body, body.contains(CGI_MARKER));
    }


    @Test
    public void testUnencodedCommandInjectionArgumentIsRejected() throws Exception {
        startCgiServlet(WINDOWS_DECODED_PATTERN, null);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+&dir", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 404, rc);
        Assert.assertFalse(body, body.contains(CGI_MARKER));
    }


    /*
     * Arguments that do not match the (configurable) encoded pattern must be
     * rejected.
     */
    @Test
    public void testEncodedPatternIsEnforced() throws Exception {
        startCgiServlet(".*", "[a-z]+");

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+SECOND", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 404, rc);
        Assert.assertFalse(body, body.contains(CGI_MARKER));

        responseBody.recycle();
        rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+second", responseBody, null);

        body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains("ARGS=[first second]"));
    }


    /*
     * ".*" disables the checks of the decoded arguments.
     */
    @Test
    public void testAllowAnyDecodedArgument() throws Exception {
        startCgiServlet(".*", null);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + SCRIPT_FILE +
                "?first+%26dir", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains("ARGS=[first &dir]"));
    }


    private void startCgiServlet(String cmdLineArgumentsDecoded, String cmdLineArgumentsEncoded)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());
        // The CGI servlet is a restricted servlet
        ctxt.setPrivileged(true);

        Wrapper w = Tomcat.addServlet(ctxt, "cgi", CGIServlet.class.getName());
        w.addInitParameter("cgiPathPrefix", CGI_PATH_PREFIX);
        w.addInitParameter("executable", "/bin/sh");
        w.addInitParameter("enableCmdLineArguments", "true");
        if (cmdLineArgumentsDecoded != null) {
            w.addInitParameter("cmdLineArgumentsDecoded", cmdLineArgumentsDecoded);
        }
        if (cmdLineArgumentsEncoded != null) {
            w.addInitParameter("cmdLineArgumentsEncoded", cmdLineArgumentsEncoded);
        }
        w.setLoadOnStartup(1);
        ctxt.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();
    }


    private static String toString(ByteChunk bc) {
        return new String(bc.getBytes(), bc.getStart(), bc.getLength(), StandardCharsets.ISO_8859_1);
    }
}
