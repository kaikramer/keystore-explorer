/*
 * Copyright 2004 - 2013 Wayne Grant
 *           2013 - 2026 Kai Kramer
 *
 * This file is part of KeyStore Explorer.
 *
 * KeyStore Explorer is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * KeyStore Explorer is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with KeyStore Explorer.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.kse.gui.util;

import com.formdev.flatlaf.util.ScaledImageIcon;

import javax.swing.ImageIcon;
import java.awt.Image;
import java.net.URL;

public class KseIcon extends ScaledImageIcon {

    public KseIcon(URL url) {
        super(new ImageIcon(url));
    }

    public KseIcon(Image image) {
        super(new ImageIcon(image));
    }

    public KseIcon(ImageIcon imageIcon) {
        super(imageIcon);
    }

    public KseIcon(ImageIcon imageIcon, int iconWidth, int iconHeight) {
        super(imageIcon, iconWidth, iconHeight);
    }

}
