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
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL a user is redirected to after a successful FORM login must never be
 * a protocol relative URL (//host or /\host) as browsers would then redirect
 * the user to a different host.
 */
public class TestFormAuthenticatorSavedRequestURL {

    @Test
    public void testNoSavedRequest() {
        Session session = new StandardSession(null);
        Assert.assertNull(new FormAuthenticator().savedRequestURL(session));
    }

    @Test
    public void testNormal() {
        doTest("/test/path", null, "/test/path");
    }

    @Test
    public void testNormalWithQueryString() {
        doTest("/test/path", "a=b", "/test/path?a=b");
    }

    @Test
    public void testDoubleSlash() {
        doTest("//evil.example.com/test/path", null, "/evil.example.com/test/path");
    }

    @Test
    public void testMultipleSlashesWithQueryString() {
        doTest("///evil.example.com", "a=b", "/evil.example.com?a=b");
    }

    @Test
    public void testSlashBackslash() {
        doTest("/\\evil.example.com/test/path", null, "/evil.example.com/test/path");
    }

    @Test
    public void testBackslashSlash() {
        doTest("\\/evil.example.com/test/path", null, "/evil.example.com/test/path");
    }

    @Test
    public void testMixed() {
        doTest("//\\\\/evil.example.com", "a=b", "/evil.example.com?a=b");
    }

    @Test
    public void testInternalDoubleSlashUnchanged() {
        doTest("/test//path", null, "/test//path");
    }

    private void doTest(String requestURI, String queryString, String expected) {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        Assert.assertEquals(expected, new FormAuthenticator().savedRequestURL(session));
    }
}
