/*
 * Copyright 2026 Ping Identity Corporation
 * All Rights Reserved.
 */
/*
 * Copyright 2026 Ping Identity Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
/*
 * Copyright (C) 2026 Ping Identity Corporation
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License (GPLv2 only)
 * or the terms of the GNU Lesser General Public License (LGPLv2.1 only)
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <http://www.gnu.org/licenses>.
 */
package com.unboundid.ldap.sdk;



import java.util.Arrays;

import com.unboundid.util.StaticUtils;



/**
 * This class provides an implementation of a password provider that can be used
 * for testing purposes.  It always provides a static password.
 */
final class TestPasswordProvider
      extends PasswordProvider
{
  // The bytes that comprise the static password to use.
  private final byte[] staticPasswordBytes;




  /**
   * Creates a new instance of this test password provider with the provided
   * static password.
   *
   * @param  staticPassword  The static password to use.  It may optionally be
   *                         {@code null} if a null password should be returned
   *                         from the {@link #getPasswordBytes()} method.
   */
  TestPasswordProvider(final String staticPassword)
  {
    if (staticPassword == null)
    {
      staticPasswordBytes = null;
    }
    else
    {
      staticPasswordBytes = StaticUtils.getBytes(staticPassword);
    }
  }




  /**
   * {@inheritDoc}
   */
  @Override()
  public byte[] getPasswordBytes()
         throws LDAPException
  {
    if (staticPasswordBytes == null)
    {
      return null;
    }
    else
    {
      return Arrays.copyOf(staticPasswordBytes, staticPasswordBytes.length);
    }
  }
}
